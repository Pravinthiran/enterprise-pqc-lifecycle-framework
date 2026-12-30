import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from control_plane.audit_log import AuditLog

try:
    import psutil
except ImportError:
    psutil = None


def run_active_operations(policy: dict) -> dict:
    """
    Stage 4 (Active Operational Use):
      1. Reads active keys from active_keyring.json
      2. Routes live PQC / Hybrid operations through a unified provider interface
      3. Collects real-time telemetry (latency ms, payload bytes, RAM MB)
      4. Enforces Gate 2 (MTU/payload cap) and Gate 3 (latency ceiling) from policy.yaml
      5. Logs every active operation & guardrail result to the NIST SP 800-57 audit ledger
    """
    keyring_path = Path("active_keyring.json")
    telemetry_path = Path("active_telemetry.json")
    audit = AuditLog(policy.get("cbom", {}).get("audit_log_path", "lifecycle_audit.jsonl"))

    if not keyring_path.exists():
        raise FileNotFoundError("active_keyring.json not found. Run 'agilityctl distribute' first.")

    agent_dir = str(Path(__file__).resolve().parent)
    if agent_dir not in sys.path:
        sys.path.insert(0, agent_dir)

    from agent import pqc_providers

    guardrails = policy.get("guardrails", {})
    max_latency_ms = float(guardrails.get("max_handshake_latency_ms", 5.0))
    max_payload_bytes = int(guardrails.get("internal_max_payload_bytes", 4096))

    active_keys = json.loads(keyring_path.read_text(encoding="utf-8"))
    proc = psutil.Process() if psutil else None

    results = []
    passed_count = 0
    alert_count = 0

    for entry in active_keys:
        t0 = time.perf_counter()
        if entry["track"] == "TRACK_A_KEM":
            provider = pqc_providers.HybridX25519MLKEMProvider("ML-KEM-768")
            tel = provider.execute_handshake()
            payload_bytes = tel.ciphertext_bytes + tel.public_key_bytes
        else:
            provider = pqc_providers.LibOQSSignatureProvider("ML-DSA-65")
            sig_info = provider.sign_and_verify(b"ACTIVE-OPS-TELEMETRY-PROBE")
            payload_bytes = int(sig_info.get("signature_bytes", 0))
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        ram_mb = round(proc.memory_info().rss / (1024 * 1024), 2) if proc else 0.0

        gate2_ok = payload_bytes <= max_payload_bytes
        gate3_ok = elapsed_ms <= max_latency_ms
        status = "OK" if (gate2_ok and gate3_ok) else "GUARDRAIL_ALERT"

        if status == "OK":
            passed_count += 1
        else:
            alert_count += 1

        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "key_id": entry["key_id"],
            "asset_id": entry["asset_id"],
            "asset_name": entry["asset_name"],
            "track": entry["track"],
            "algorithm": entry["algorithm"],
            "latency_ms": round(elapsed_ms, 3),
            "payload_bytes": payload_bytes,
            "ram_mb": ram_mb,
            "gate2_mtu_ok": gate2_ok,
            "gate3_latency_ok": gate3_ok,
            "status": status,
        }
        results.append(record)

        audit.record(
            asset_id=entry["asset_id"],
            stage="4. Active Operational Use",
            state="ACTIVE",
            details={
                "key_id": entry["key_id"],
                "latency_ms": record["latency_ms"],
                "payload_bytes": payload_bytes,
                "gate2_mtu_ok": gate2_ok,
                "gate3_latency_ok": gate3_ok,
                "status": status,
            },
        )

    telemetry_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    return {
        "ops_executed": len(results),
        "passed": passed_count,
        "alerts": alert_count,
        "telemetry_path": str(telemetry_path),
    }