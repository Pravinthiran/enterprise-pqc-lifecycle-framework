import json
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from control_plane.audit_log import AuditLog


def run_rotation_cycle(policy: dict, simulate_rollback: bool = True) -> dict:
    """
    Stage 5 (Automated Rotation):
      1. Loads active keys from active_keyring.json
      2. Transitions v1 -> DEACTIVATED (read-only decrypt/verify overlap window)
      3. Mints v2 -> ACTIVE for new traffic using native liboqs wrappers
      4. Optionally rehearses an atomic rollback on one middlebox-constrained asset
      5. Writes updated keyring to rotated_keyring.json and logs all NIST SP 800-57 transitions
    """
    keyring_path = Path("active_keyring.json")
    rotated_path = Path("rotated_keyring.json")
    audit = AuditLog(policy.get("cbom", {}).get("audit_log_path", "lifecycle_audit.jsonl"))

    if not keyring_path.exists():
        raise FileNotFoundError("active_keyring.json not found. Run 'agilityctl distribute' first.")

    agent_dir = str(Path(__file__).resolve().parent)
    if agent_dir not in sys.path:
        sys.path.insert(0, agent_dir)

    from agent import pqc_providers

    guardrails = policy.get("guardrails", {})
    overlap_days = int(guardrails.get("dual_version_overlap_days", 7))
    now = datetime.now(timezone.utc)
    overlap_end = (now + timedelta(days=overlap_days)).isoformat()

    active_keys = json.loads(keyring_path.read_text(encoding="utf-8"))
    rotated_records = []
    rolled_back_count = 0

    for idx, v1 in enumerate(active_keys):
        # 1. Transition v1 to DEACTIVATED (read-only during dual-version overlap)
        v1_deactivated = {
            **v1,
            "version": 1,
            "state": "DEACTIVATED",
            "overlap_mode": "READ_ONLY_DECRYPT_VERIFY",
            "overlap_ends_at": overlap_end,
        }
        audit.record(
            asset_id=v1["asset_id"],
            stage="5. Automated Rotation",
            state="DEACTIVATED",
            details={
                "key_id": v1["key_id"],
                "version": 1,
                "overlap_ends_at": overlap_end,
                "reason": "scheduled_dual_version_rotation",
            },
        )

        # 2. Mint v2 candidate
        v2_key_id = f"key-{uuid.uuid4().hex[:12]}"
        rollback_triggered = simulate_rollback and idx == len(active_keys) - 1

        if rollback_triggered:
            # Rehearse failed rotation (e.g., peer firewall 512B MTU rejection) -> atomic rollback
            rolled_back_count += 1
            v2_record = {
                "key_id": v2_key_id,
                "asset_id": v1["asset_id"],
                "asset_name": v1["asset_name"],
                "track": v1["track"],
                "version": 2,
                "algorithm": v1["algorithm"],
                "state": "ACTIVE",
                "reverted_to_fallback": True,
                "pqc:rollback_reason": "Simulated peer middlebox rejected 1216B ClientHello (512B MTU cap)",
                "previous_key_id": v1["key_id"],
            }
            audit.record(
                asset_id=v1["asset_id"],
                stage="5. Automated Rotation",
                state="ACTIVE",
                details={
                    "key_id": v2_key_id,
                    "version": 2,
                    "status": "ROLLED_BACK",
                    "pqc:rollback_reason": v2_record["pqc:rollback_reason"],
                },
            )
        else:
            if v1["track"] == "TRACK_A_KEM":
                tel = pqc_providers.HybridX25519MLKEMProvider("ML-KEM-768").execute_handshake()
                crypto_meta = {
                    "public_key_bytes": tel.public_key_bytes,
                    "ciphertext_bytes": tel.ciphertext_bytes,
                }
            else:
                crypto_meta = pqc_providers.LibOQSSignatureProvider("ML-DSA-65").sign_and_verify(
                    b"ROTATION-V2-VERIFICATION-PROBE"
                )

            v2_record = {
                "key_id": v2_key_id,
                "asset_id": v1["asset_id"],
                "asset_name": v1["asset_name"],
                "track": v1["track"],
                "version": 2,
                "algorithm": v1["algorithm"],
                "state": "ACTIVE",
                "previous_key_id": v1["key_id"],
                "reverted_to_fallback": False,
                "crypto_telemetry": crypto_meta,
                "rotated_at": now.isoformat(),
            }
            audit.record(
                asset_id=v1["asset_id"],
                stage="5. Automated Rotation",
                state="ACTIVE",
                details={
                    "key_id": v2_key_id,
                    "version": 2,
                    "status": "ROTATED_SUCCESS",
                    "previous_key_id": v1["key_id"],
                },
            )

        rotated_records.append({"v1": v1_deactivated, "v2": v2_record})

    rotated_path.write_text(json.dumps(rotated_records, indent=2), encoding="utf-8")
    return {
        "assets_rotated": len(rotated_records),
        "rolled_back": rolled_back_count,
        "rotated_path": str(rotated_path),
    }