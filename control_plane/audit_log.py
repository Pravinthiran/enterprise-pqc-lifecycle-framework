import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

NIST_STATES = {
    "DISCOVERED",
    "PRE_ACTIVATION",
    "ACTIVE",
    "DEACTIVATED",
    "COMPROMISED",
    "DESTROYED",
}


class AuditLog:
    def __init__(self, log_path: str = "lifecycle_audit.jsonl"):
        self.log_path = Path(log_path)

    def _get_last_hash(self) -> str:
        if not self.log_path.exists() or self.log_path.stat().st_size == 0:
            return "0" * 64
        with self.log_path.open("rb") as f:
            lines = f.read().splitlines()
            if not lines:
                return "0" * 64
            last_entry = json.loads(lines[-1].decode("utf-8"))
            return last_entry.get("entry_hash", "0" * 64)

    def record(self, asset_id: str, stage: str, state: str, details: dict | None = None) -> dict:
        if state not in NIST_STATES:
            raise ValueError(f"Invalid NIST SP 800-57 state: {state}")

        prev_hash = self._get_last_hash()
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "asset_id": asset_id,
            "stage": stage,
            "state": state,
            "details": details or {},
            "prev_hash": prev_hash,
        }
        payload = json.dumps(entry, sort_keys=True).encode("utf-8")
        entry["entry_hash"] = hashlib.sha256(payload).hexdigest()

        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
        return entry

    def verify_chain(self) -> tuple[bool, int]:
        if not self.log_path.exists():
            return True, 0
        expected_prev = "0" * 64
        count = 0
        with self.log_path.open("r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                entry = json.loads(line)
                recorded_hash = entry.pop("entry_hash", "")
                if entry.get("prev_hash") != expected_prev:
                    return False, count
                recomputed = hashlib.sha256(
                    json.dumps(entry, sort_keys=True).encode("utf-8")
                ).hexdigest()
                if recomputed != recorded_hash:
                    return False, count
                expected_prev = recorded_hash
                count += 1
        return True, count