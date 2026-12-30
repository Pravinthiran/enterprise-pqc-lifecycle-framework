import datetime
import json
import uuid
from pathlib import Path
from typing import Any

from static_scanner import run_static_scan
from dynamic_scanner import scan_certificate_files, scan_tls_endpoint

VALID_LIFECYCLE_STATES = ("Discovered", "Scored", "Migrated", "Rolled Back")


def compile_cyclonedx_cbom(
    repo_path: str,
    output_path: str = "cbom.json",
    tls_endpoints: list[tuple[str, int]] | None = None,
) -> dict[str, Any]:
    """Aggregates static and dynamic findings into a CycloneDX 1.6+ CBOM with lifecycle tracking."""
    root = Path(repo_path)
    app_bom_ref = f"app-{root.name}"

    aggregated_findings: list[dict[str, Any]] = []
    aggregated_findings.extend(run_static_scan(root))
    aggregated_findings.extend(scan_certificate_files(root))

    if tls_endpoints:
        for host, port in tls_endpoints:
            aggregated_findings.extend(scan_tls_endpoint(host, port))

    components: list[dict[str, Any]] = []
    dependency_refs: list[str] = []

    for idx, item in enumerate(aggregated_findings, start=1):
        bom_ref = f"crypto-{item['asset_type']}-{idx:03d}"
        dependency_refs.append(bom_ref)

        crypto_props: dict[str, Any] = {
            "assetType": item["asset_type"],
        }
        if item.get("oid"):
            crypto_props["oid"] = item["oid"]

        if item["asset_type"] == "algorithm":
            crypto_props["algorithmProperties"] = {
                "primitive": item["cyclone_primitive"],
                "algorithmFamily": item["algorithm_family"],
                "parameterSetIdentifier": item["parameter_set"],
                "classicalSecurityLevel": item["classical_security_bits"],
                "nistQuantumSecurityLevel": item["nist_quantum_level"],
            }
        elif item["asset_type"] == "certificate":
            crypto_props["certificateProperties"] = {
                "subjectName": item.get("subject", ""),
                "issuerName": item.get("issuer", ""),
                "notValidBefore": item.get("not_valid_before", ""),
                "notValidAfter": item.get("not_valid_after", ""),
                "signatureAlgorithmRef": item.get("signature_algorithm", ""),
                "certificateFormat": "X.509",
                "certificateExtension": Path(item["file"]).suffix.lstrip(".") or "pem",
            }

        properties = [
            {"name": "pqc:lifecycle_state", "value": "Discovered"},
            {"name": "pqc:discovery_modality", "value": item["source_modality"]},
            {"name": "pqc:exposure_tier", "value": item["exposure_tier"]},
            {"name": "pqc:quantum_vulnerable", "value": str(item["quantum_vulnerable"]).lower()},
            {"name": "pqc:nist_status", "value": item["nist_status"]},
            {"name": "pqc:migration_target", "value": item["pqc_migration_target"]},
        ]

        components.append({
            "bom-ref": bom_ref,
            "type": "cryptographic-asset",
            "name": item["primitive"],
            "version": item["parameter_set"],
            "evidence": {
                "occurrences": [
                    {
                        "location": item["file"],
                        "line": item["line"],
                    }
                ]
            },
            "cryptoProperties": crypto_props,
            "properties": properties,
        })

    cbom_document = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "PQC-CBOM-Discovery-Engine",
                        "version": "1.0.0",
                    }
                ]
            },
            "component": {
                "bom-ref": app_bom_ref,
                "type": "application",
                "name": root.name,
            },
        },
        "components": components,
        "dependencies": [
            {
                "ref": app_bom_ref,
                "dependsOn": dependency_refs,
            }
        ],
    }

    Path(output_path).write_text(json.dumps(cbom_document, indent=2), encoding="utf-8")
    return cbom_document


def transition_asset_state(cbom_path: str, bom_ref: str, new_state: str) -> None:
    """Transitions an asset across Discovered -> Scored -> Migrated -> Rolled Back."""
    if new_state not in VALID_LIFECYCLE_STATES:
        raise ValueError(f"Invalid state '{new_state}'. Must be one of {VALID_LIFECYCLE_STATES}")

    path = Path(cbom_path)
    cbom = json.loads(path.read_text(encoding="utf-8"))

    for comp in cbom.get("components", []):
        if comp.get("bom-ref") == bom_ref:
            for prop in comp.get("properties", []):
                if prop["name"] == "pqc:lifecycle_state":
                    prop["value"] = new_state
                    break

    cbom["version"] = cbom.get("version", 1) + 1
    path.write_text(json.dumps(cbom, indent=2), encoding="utf-8")


if __name__ == "__main__":
    cbom = compile_cyclonedx_cbom("mock_fin_enterprise", "cbom.json")
    print(f"Compiled CycloneDX 1.6 CBOM with {len(cbom['components'])} assets -> cbom.json")