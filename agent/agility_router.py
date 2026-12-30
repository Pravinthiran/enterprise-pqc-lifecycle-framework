import copy
import datetime
import json
import time
from pathlib import Path
from typing import Any

from cbom_compiler import transition_asset_state
from pqc_providers import (
    ClassicalECDSASignatureProvider,
    ClassicalX25519Provider,
    HybridX25519MLKEMProvider,
    KeyExchangeProvider,
    LibOQSSignatureProvider,
    PureMLKEMProvider,
    SignatureProvider,
)


class CryptoAgilityRouter:
    """
    Policy-Driven Provider-Pattern Swap Router with autonomous interoperability evaluation,
    SLA latency guardrails, and transactional rollback synchronized with cbom.json.
    """

    def __init__(self, cbom_path: str = "cbom.json"):
        self.cbom_path = Path(cbom_path)
        self.active_providers: dict[str, KeyExchangeProvider | SignatureProvider] = {}
        self.audit_log: list[dict[str, Any]] = []
        self._bootstrap_legacy_providers()

    def _load_cbom(self) -> dict[str, Any]:
        return json.loads(self.cbom_path.read_text(encoding="utf-8"))

    def _save_cbom(self, cbom_data: dict[str, Any]) -> None:
        self.cbom_path.write_text(json.dumps(cbom_data, indent=2), encoding="utf-8")

    def _bootstrap_legacy_providers(self) -> None:
        """Binds initial classical providers based on discovered CBOM assets."""
        cbom = self._load_cbom()
        for comp in cbom.get("components", []):
            ref = comp["bom-ref"]
            name = comp["name"].upper()
            if "RSA" in name:
                self.active_providers[ref] = ClassicalX25519Provider()
            elif "ECDSA" in name or "SHA-1" in name:
                self.active_providers[ref] = ClassicalECDSASignatureProvider()

    @staticmethod
    def get_asset_policy(component: dict[str, Any]) -> dict[str, Any]:
        """
        Determines business & technical migration policy directly from CBOM asset metadata:
        - Cryptographic Track (KEM vs. Signature)
        - Peer/Middlebox Max Payload Buffer (bytes)
        - Latency SLA Ceiling (ms)
        """
        name = component["name"].upper()
        props = {p["name"]: p["value"] for p in component.get("properties", [])}
        exposure = props.get("pqc:exposure_tier", "Internal-Service")
        occ_loc = component["evidence"]["occurrences"][0]["location"].lower()

        # 1. Determine Cryptographic Track & Allowed PQC Profiles
        if "RSA" in name and "gateway.pem" not in occ_loc:
            track = "Track A: Key Exchange (KEM)"
            allowed_targets = ["HYBRID-ML-KEM-768", "PURE-ML-KEM-768"]
        elif "RSA" in name and "gateway.pem" in occ_loc:
            # Perimeter TLS gateway negotiates KEM key share in ClientHello
            track = "Track A: TLS Key Exchange (KEM)"
            allowed_targets = ["HYBRID-ML-KEM-768", "PURE-ML-KEM-768"]
        else:
            # ECDSA-P256 and SHA-1 require Digital Signature / Integrity authentication
            track = "Track B: Digital Signature & Integrity"
            allowed_targets = ["ML-DSA-65", "SLH-DSA"]

        # 2. Determine Network MTU / Middlebox Buffer & SLA Policy by Exposure Tier
        if exposure == "Tier-1-Perimeter-Gateway":
            return {
                "track": track,
                "allowed_targets": allowed_targets,
                "max_payload_bytes": 1150,  # Legacy external SWIFT firewall inspects up to 1,150B ClientHello
                "max_latency_ms": 5.0,
                "policy_profile": "External Partner Gateway (Strict 1,150B Middlebox Cap | 5.0ms SLA)",
            }
        if exposure == "Tier-2-Internal-mTLS":
            return {
                "track": track,
                "allowed_targets": allowed_targets,
                "max_payload_bytes": 8192,  # Upgraded internal mesh supports ML-DSA (3,309B) but caps <17KB SLH-DSA
                "max_latency_ms": 5.0,
                "policy_profile": "Internal Service Mesh (8,192B mTLS Buffer | 5.0ms SLA)",
            }
        return {
            "track": track,
            "allowed_targets": allowed_targets,
            "max_payload_bytes": 4096,  # Internal microservices support ML-KEM (1,216B) & ML-DSA (3,309B)
            "max_latency_ms": 15.0,
            "policy_profile": "Core Internal Microservice (4,096B Buffer | 15.0ms SLA)",
        }

    def _resolve_target_provider(self, target_mode: str) -> KeyExchangeProvider | SignatureProvider:
        mode = target_mode.upper()
        if mode == "HYBRID-ML-KEM-768":
            return HybridX25519MLKEMProvider("ML-KEM-768")
        if mode == "PURE-ML-KEM-768":
            return PureMLKEMProvider("ML-KEM-768")
        if mode == "ML-DSA-65":
            return LibOQSSignatureProvider("ML-DSA-65")
        if mode == "SLH-DSA":
            return LibOQSSignatureProvider("SLH-DSA")
        raise ValueError(f"Unsupported PQC migration target mode: {target_mode}")

    def migrate_asset(
        self,
        bom_ref: str,
        target_mode: str,
    ) -> dict[str, Any]:
        """
        Autonomously evaluates cryptographic track compatibility, peer payload/MTU limits,
        and SLA latency thresholds. Commits 'Migrated' if all policy gates pass, or
        atomically reverts to 'Rolled Back' with the exact technical root cause.
        """
        cbom_snapshot = self._load_cbom()
        prior_provider = self.active_providers.get(bom_ref)

        target_comp = next(
            (c for c in cbom_snapshot.get("components", []) if c["bom-ref"] == bom_ref),
            None,
        )
        if not target_comp:
            raise KeyError(f"Asset '{bom_ref}' not found in {self.cbom_path}")

        props = {p["name"]: p["value"] for p in target_comp.get("properties", [])}
        prior_state = props.get("pqc:lifecycle_state", "Discovered")
        policy = self.get_asset_policy(target_comp)
        candidate_provider = self._resolve_target_provider(target_mode)

        try:
            # Gate 1: Cryptographic Track / Role Compatibility
            if target_mode.upper() not in policy["allowed_targets"]:
                raise ValueError(
                    f"Policy Violation: {target_mode} is incompatible with {policy['track']} "
                    f"(Allowed: {', '.join(policy['allowed_targets'])})"
                )

            # Gate 2: Pre-Flight Handshake / Signature & Middlebox Buffer Probe
            t0 = time.perf_counter()
            if isinstance(candidate_provider, KeyExchangeProvider):
                telemetry = candidate_provider.execute_handshake(
                    peer_max_payload_bytes=policy["max_payload_bytes"]
                )
                probe_details = {
                    "public_key_bytes": telemetry.public_key_bytes,
                    "ciphertext_bytes": telemetry.ciphertext_bytes,
                    "shared_secret_bytes": telemetry.shared_secret_bytes,
                }
            else:
                probe_details = candidate_provider.sign_and_verify(
                    b"PQC-AGILITY-PREFLIGHT-PROBE",
                    peer_max_payload_bytes=policy["max_payload_bytes"],
                )
            probe_latency_ms = (time.perf_counter() - t0) * 1000.0

            # Gate 3: Latency SLA Enforcement
            if probe_latency_ms > policy["max_latency_ms"]:
                raise TimeoutError(
                    f"SLA Breach: {candidate_provider.name} latency ({probe_latency_ms:.2f}ms) "
                    f"exceeded service SLA ceiling ({policy['max_latency_ms']}ms)"
                )

            # All Gates Passed -> Commit Swap Atomically
            self.active_providers[bom_ref] = candidate_provider
            cbom_updated = copy.deepcopy(cbom_snapshot)
            for comp in cbom_updated["components"]:
                if comp["bom-ref"] == bom_ref:
                    comp["properties"] = [
                        p for p in comp["properties"]
                        if p["name"] not in {"pqc:active_provider", "pqc:rollback_reason"}
                    ]
                    comp["properties"].append(
                        {"name": "pqc:active_provider", "value": candidate_provider.name}
                    )
            self._save_cbom(cbom_updated)
            transition_asset_state(str(self.cbom_path), bom_ref, "Migrated")

            event = {
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "bom_ref": bom_ref,
                "previous_state": prior_state,
                "new_state": "Migrated",
                "active_provider": candidate_provider.name,
                "policy_applied": policy["policy_profile"],
                "status": "SUCCESS",
                "telemetry": probe_details,
            }
            self.audit_log.append(event)
            return event

        except Exception as exc:
            # Transactional Rollback: Restore prior provider & mark 'Rolled Back' safely
            if prior_provider is not None:
                self.active_providers[bom_ref] = prior_provider

            cbom_rollback = copy.deepcopy(cbom_snapshot)
            for comp in cbom_rollback["components"]:
                if comp["bom-ref"] == bom_ref:
                    comp["properties"] = [
                        p for p in comp["properties"]
                        if p["name"] not in {"pqc:active_provider", "pqc:rollback_reason"}
                    ]
                    comp["properties"].extend([
                        {
                            "name": "pqc:active_provider",
                            "value": prior_provider.name if prior_provider else "Classical-Fallback",
                        },
                        {"name": "pqc:rollback_reason", "value": str(exc)},
                    ])
            self._save_cbom(cbom_rollback)
            transition_asset_state(str(self.cbom_path), bom_ref, "Rolled Back")

            event = {
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "bom_ref": bom_ref,
                "previous_state": prior_state,
                "new_state": "Rolled Back",
                "active_provider": prior_provider.name if prior_provider else "Classical-Fallback",
                "policy_applied": policy["policy_profile"],
                "status": "ROLLED_BACK",
                "reason": str(exc),
            }
            self.audit_log.append(event)
            return event