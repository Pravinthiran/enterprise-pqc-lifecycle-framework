import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from control_plane.audit_log import AuditLog


def _load_pqc_providers():
    from agent import pqc_providers
    return pqc_providers


def mint_key_for_asset(comp: dict, policy: dict) -> dict:
    """
    Stage 2 (Generation & Provisioning):
      - Reads Track A / Track B target from policy.yaml
      - Uses native liboqs wrappers in agent/pqc_providers.py
      - Binds NIST SP 800-130 metadata (owner, algorithm, cryptoperiod, risk tier, usage_mask)
      - Returns a key record in PRE_ACTIVATION state
    """
    pqc = _load_pqc_providers()
    bom_ref = comp.get("bom-ref", "unknown")
    name = (comp.get("name") or "").upper()

    routing = policy.get("routing_policy", {})
    guardrails = policy.get("guardrails", {})

    # Track A (Key Establishment / Confidentiality) vs Track B (Signatures / Auth)
    if "RSA" in name or "KEM" in name or "X25519" in name:
        track = "TRACK_A_KEM"
        algorithm = routing.get("track_a_default", "X25519+ML-KEM-768")
        usage_mask = ["KEY_ESTABLISHMENT", "ENCAPSULATE", "DECAPSULATE"]
        cryptoperiod_days = int(guardrails.get("tls_cert_max_days", 90))
        provider = pqc.HybridX25519MLKEMProvider("ML-KEM-768")
        telemetry = provider.execute_handshake()
        key_meta = {
            "public_key_bytes": telemetry.public_key_bytes,
            "ciphertext_bytes": telemetry.ciphertext_bytes,
            "shared_secret_bytes": telemetry.shared_secret_bytes,
        }
    else:
        track = "TRACK_B_DSA"
        algorithm = routing.get("track_b_default", "ML-DSA-65")
        usage_mask = ["SIGN", "VERIFY", "AUTHENTICATE"]
        cryptoperiod_days = int(guardrails.get("data_key_max_days", 365))
        provider = pqc.LibOQSSignatureProvider("ML-DSA-65")
        key_meta = provider.sign_and_verify(b"NIST-SP-800-130-MINT-PROBE")

    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=cryptoperiod_days)

    return {
        "key_id": f"key-{uuid.uuid4().hex[:12]}",
        "asset_id": bom_ref,
        "asset_name": comp.get("name"),
        "track": track,
        "algorithm": algorithm,
        "state": "PRE_ACTIVATION",
        "metadata": {
            "standard": "NIST SP 800-130",
            "owner": "enterprise-crypto-control-plane",
            "usage_mask": usage_mask,
            "cryptoperiod_days": cryptoperiod_days,
            "created_at": now.isoformat(),
            "expires_at": expires_at.isoformat(),
            "quantum_risk_tier": comp.get("pqc:tier", "Tier-1"),
        },
        "crypto_telemetry": key_meta,
    }


def run_provisioning_cycle(policy: dict) -> dict:
    cbom_path = Path(policy.get("cbom", {}).get("path", "cbom.json"))
    audit = AuditLog(policy.get("cbom", {}).get("audit_log_path", "lifecycle_audit.jsonl"))
    store_path = Path("minted_keys.json")

    if not cbom_path.exists():
        raise FileNotFoundError(f"CBOM not found at {cbom_path}. Run 'agilityctl discover' first.")

    cbom = json.loads(cbom_path.read_text(encoding="utf-8"))
    components = cbom.get("components", [])

    minted = []
    for comp in components:
        record = mint_key_for_asset(comp, policy)
        minted.append(record)
        audit.record(
            asset_id=record["asset_id"],
            stage="2. Generation & Provisioning",
            state="PRE_ACTIVATION",
            details={
                "key_id": record["key_id"],
                "track": record["track"],
                "algorithm": record["algorithm"],
                "expires_at": record["metadata"]["expires_at"],
            },
        )

    store_path.write_text(json.dumps(minted, indent=2), encoding="utf-8")
    return {"keys_minted": len(minted), "store_path": str(store_path)}