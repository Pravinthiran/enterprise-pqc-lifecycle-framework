import base64
import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from control_plane.audit_log import AuditLog


def _wrap_payload(payload: dict, kek: bytes) -> dict:
    """
    Simulates authenticated key wrapping (envelope encryption) for
    agent-to-control-plane delivery without exposing plaintext material on disk.
    """
    raw = json.dumps(payload, sort_keys=True).encode("utf-8")
    nonce = os.urandom(12)
    keystream = hashlib.sha256(kek + nonce).digest()
    # Repeating keystream XOR for lightweight demo wrapping + HMAC-SHA256 integrity tag
    ciphertext = bytes(b ^ keystream[i % len(keystream)] for i, b in enumerate(raw))
    tag = hmac.new(kek, nonce + ciphertext, hashlib.sha256).hexdigest()
    return {
        "alg": "ENVELOPE-SHA256-HMAC",
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "auth_tag": tag,
    }


def _simulate_graceful_reload(asset_name: str, key_id: str) -> dict:
    """Simulates a zero-downtime SIGHUP / hot provider swap on the target service."""
    return {
        "signal": "SIGHUP_SIMULATED",
        "service": asset_name,
        "loaded_key_id": key_id,
        "dropped_requests": 0,
        "reloaded_at": datetime.now(timezone.utc).isoformat(),
    }


def run_distribution_cycle(policy: dict) -> dict:
    """
    Stage 3 (Distribution & Injection):
      1. Loads minted keys (PRE_ACTIVATION) from minted_keys.json
      2. Wraps each credential using an ephemeral Key Encryption Key (KEK)
      3. Injects wrapped descriptors into runtime keyring (active_keyring.json)
      4. Triggers simulated graceful reload and logs ACTIVE state to audit ledger
    """
    audit = AuditLog(policy.get("cbom", {}).get("audit_log_path", "lifecycle_audit.jsonl"))
    minted_path = Path("minted_keys.json")
    keyring_path = Path("active_keyring.json")

    if not minted_path.exists():
        raise FileNotFoundError("minted_keys.json not found. Run 'agilityctl provision' first.")

    minted_keys = json.loads(minted_path.read_text(encoding="utf-8"))
    ephemeral_kek = os.urandom(32)
    kek_fingerprint = hashlib.sha256(ephemeral_kek).hexdigest()[:16]

    injected = []
    for rec in minted_keys:
        wrapped = _wrap_payload(
            {
                "key_id": rec["key_id"],
                "algorithm": rec["algorithm"],
                "track": rec["track"],
                "metadata": rec["metadata"],
            },
            ephemeral_kek,
        )
        reload_info = _simulate_graceful_reload(rec["asset_name"], rec["key_id"])

        active_entry = {
            **rec,
            "state": "ACTIVE",
            "delivery": {
                "transport": "mTLS-simulated",
                "kek_fingerprint": kek_fingerprint,
                "wrapped_envelope": wrapped,
            },
            "injection": {
                "target": "volatile_memory_keyring",
                "plaintext_on_disk": False,
                "reload": reload_info,
            },
        }
        injected.append(active_entry)

        audit.record(
            asset_id=rec["asset_id"],
            stage="3. Distribution & Injection",
            state="ACTIVE",
            details={
                "key_id": rec["key_id"],
                "algorithm": rec["algorithm"],
                "kek_fingerprint": kek_fingerprint,
                "dropped_requests": 0,
            },
        )

    keyring_path.write_text(json.dumps(injected, indent=2), encoding="utf-8")
    return {"keys_injected": len(injected), "keyring_path": str(keyring_path)}