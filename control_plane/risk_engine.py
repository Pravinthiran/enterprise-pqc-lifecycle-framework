import json
from pathlib import Path
from typing import Any
import pandas as pd

from cbom_compiler import transition_asset_state

# Domain telemetry lookup simulating CMDB / network flow metadata per asset location
ASSET_CONTEXT_PROFILES: dict[str, dict[str, Any]] = {
    "certs/legacy_swift_gateway.pem": {
        "service_name": "SWIFT Interbank Gateway",
        "data_shelf_life_years": 20.0,     # D: Long-term cross-border financial records (>15 yrs = Critical)
        "migration_time_years": 1.5,       # T: PKI + partner rollover window
        "business_criticality": "High",
        "daily_throughput_gb": 480.0,      # High-volume external traffic (tie-breaker)
    },
    "services/payment_gateway.py": {
        "service_name": "Core Payment Checksum & Keygen",
        "data_shelf_life_years": 15.0,     # D: Payment ledger retention
        "migration_time_years": 2.0,       # T: Requires code refactoring + regression QA
        "business_criticality": "High",
        "daily_throughput_gb": 320.0,
    },
    "services/treasury_signer.py": {
        "service_name": "Treasury Settlement Signer",
        "data_shelf_life_years": 15.0,     # D: Sovereign/institutional settlement non-repudiation
        "migration_time_years": 1.8,       # T: HSM/library signing cutover
        "business_criticality": "High",
        "daily_throughput_gb": 115.0,
    },
    "certs/internal_ecc_auth.pem": {
        "service_name": "Internal Service mTLS Auth",
        "data_shelf_life_years": 7.0,      # D: Ephemeral session authentication
        "migration_time_years": 1.0,       # T: Automated internal cert rotation
        "business_criticality": "Medium",
        "daily_throughput_gb": 95.0,
    },
}

DEFAULT_CONTEXT = {
    "service_name": "Unclassified Enterprise Service",
    "data_shelf_life_years": 10.0,
    "migration_time_years": 1.5,
    "business_criticality": "Medium",
    "daily_throughput_gb": 50.0,
}


def _score_algorithm_vulnerability(primitive: str, nist_status: str) -> float:
    """Scores cryptographic primitive susceptibility (0 = Quantum-Safe, 100 = Shor-Vulnerable)."""
    prim_upper = primitive.upper()
    if any(safe in prim_upper for safe in ("AES-256", "ML-KEM", "ML-DSA", "SLH-DSA", "SHA-256", "SHA3")):
        return 0.0
    if any(asym in prim_upper for asym in ("RSA", "ECDSA", "ECDH", "DSA", "DH")):
        return 100.0
    if nist_status == "deprecated" or "SHA-1" in prim_upper or "MD5" in prim_upper:
        return 85.0
    return 50.0


def _score_shelf_life(d_years: float) -> float:
    """Maps Data Confidentiality Shelf-Life (D) to a 0-100 risk score (>15 yrs = Critical)."""
    if d_years > 15:
        return 100.0
    if d_years >= 10:
        return 80.0
    if d_years >= 5:
        return 55.0
    return 25.0


def _score_adversary_accessibility(exposure_tier: str) -> float:
    """Scores ease of passive traffic harvesting (HNDL interception)."""
    tier_lower = exposure_tier.lower()
    if "tier-1" in tier_lower or "perimeter" in tier_lower or "network" in tier_lower:
        return 100.0
    if "tier-2" in tier_lower or "mtls" in tier_lower:
        return 70.0
    return 55.0


def _score_business_criticality(criticality: str) -> float:
    mapping = {"High": 100.0, "Medium": 65.0, "Low": 30.0}
    return mapping.get(criticality, 65.0)


def _score_agility_debt(modality: str, asset_type: str) -> float:
    """Hardcoded source calls (static-ast) carry higher refactoring debt than external certs."""
    if modality == "static-ast":
        return 90.0
    if asset_type == "certificate":
        return 55.0
    return 70.0


def _assign_priority_tier(mps: float, mosca_violated: bool) -> tuple[int, str]:
    """Assigns Migration Priority Tier (1 = Immediate .. 4 = Long Tail)."""
    if mps >= 80.0 and mosca_violated:
        return 1, "Tier 1 – Immediate"
    if mps >= 65.0 or mosca_violated:
        return 2, "Tier 2 – High Priority"
    if mps >= 45.0:
        return 3, "Tier 3 – Planned"
    return 4, "Tier 4 – Long Tail"


def run_risk_quantification(
    cbom_path: str = "cbom.json",
    crqc_horizon_q_years: float = 2.0,
    output_csv: str = "risk_prioritization_report.csv",
    update_cbom_states: bool = True,
) -> pd.DataFrame:
    """
    Ingests CycloneDX 1.6+ cbom.json into a pandas DataFrame, evaluates Mosca's Theorem
    (D + T >= Q) using the accelerated 2.0-year horizon, computes composite Migration
    Priority Scores (MPS), ranks assets with throughput tie-breaking, and transitions
    CBOM asset states to 'Scored'.
    """
    cbom_file = Path(cbom_path)
    cbom = json.loads(cbom_file.read_text(encoding="utf-8"))

    rows: list[dict[str, Any]] = []

    for comp in cbom.get("components", []):
        bom_ref = comp["bom-ref"]
        primitive = comp["name"]
        asset_type = comp["cryptoProperties"]["assetType"]
        occ = comp["evidence"]["occurrences"][0]
        location = occ["location"]
        line = occ["line"]

        props = {p["name"]: p["value"] for p in comp.get("properties", [])}
        modality = props.get("pqc:discovery_modality", "unknown")
        exposure_tier = props.get("pqc:exposure_tier", "Internal-Service")
        nist_status = props.get("pqc:nist_status", "quantum-vulnerable")
        migration_target = props.get("pqc:migration_target", "ML-KEM-768 / ML-DSA-65")

        ctx = ASSET_CONTEXT_PROFILES.get(location, DEFAULT_CONTEXT)
        d_years = float(ctx["data_shelf_life_years"])
        t_years = float(ctx["migration_time_years"])
        q_years = float(crqc_horizon_q_years)
        criticality = ctx["business_criticality"]
        throughput_gb = float(ctx["daily_throughput_gb"])

        # 1. Dimension Sub-Scores (0 - 100)
        v_alg = _score_algorithm_vulnerability(primitive, nist_status)
        s_shelf = _score_shelf_life(d_years)
        a_exp = _score_adversary_accessibility(exposure_tier)
        c_sys = _score_business_criticality(criticality)
        a_debt = _score_agility_debt(modality, asset_type)

        # 2. Programmatic Mosca's Theorem: D + T >= Q
        mosca_sum = round(d_years + t_years, 2)
        mosca_margin = round(mosca_sum - q_years, 2)
        mosca_violated = bool(mosca_sum >= q_years)

        # 3. Composite Migration Priority Score (MPS)
        mps = round(
            (0.30 * v_alg)
            + (0.25 * s_shelf)
            + (0.20 * a_exp)
            + (0.15 * c_sys)
            + (0.10 * a_debt),
            2,
        )

        tier_rank, priority_tier = _assign_priority_tier(mps, mosca_violated)

        rows.append({
            "bom_ref": bom_ref,
            "service_name": ctx["service_name"],
            "location": location,
            "line": line,
            "primitive": primitive,
            "asset_type": asset_type,
            "exposure_tier": exposure_tier,
            "D_shelf_life_yrs": d_years,
            "T_migration_yrs": t_years,
            "Q_crqc_horizon_yrs": q_years,
            "D_plus_T": mosca_sum,
            "mosca_margin_yrs": mosca_margin,
            "mosca_violated": mosca_violated,
            "V_alg": v_alg,
            "S_shelf": s_shelf,
            "A_exp": a_exp,
            "C_sys": c_sys,
            "A_debt": a_debt,
            "MPS": mps,
            "tier_rank": tier_rank,
            "priority_tier": priority_tier,
            "daily_throughput_gb": throughput_gb,
            "migration_target": migration_target,
        })

    df = pd.DataFrame(rows)

    # Sort by Tier Rank (ASC), Composite MPS (DESC), and Throughput Tie-Breaker (DESC)
    df = df.sort_values(
        by=["tier_rank", "MPS", "daily_throughput_gb"],
        ascending=[True, False, False],
    ).reset_index(drop=True)
    df["execution_rank"] = df.index + 1

    # Persist risk telemetry back into cbom.json and transition state: Discovered -> Scored
    if update_cbom_states:
        score_lookup = df.set_index("bom_ref").to_dict(orient="index")
        for comp in cbom.get("components", []):
            ref = comp["bom-ref"]
            if ref in score_lookup:
                rec = score_lookup[ref]
                # Remove old risk properties if re-running idempotently
                comp["properties"] = [
                    p for p in comp["properties"]
                    if not p["name"].startswith("pqc:risk_") and not p["name"].startswith("pqc:mosca_")
                ]
                comp["properties"].extend([
                    {"name": "pqc:mosca_q_horizon", "value": str(rec["Q_crqc_horizon_yrs"])},
                    {"name": "pqc:mosca_d_plus_t", "value": str(rec["D_plus_T"])},
                    {"name": "pqc:mosca_violated", "value": str(rec["mosca_violated"]).lower()},
                    {"name": "pqc:risk_mps", "value": str(rec["MPS"])},
                    {"name": "pqc:risk_priority_tier", "value": rec["priority_tier"]},
                    {"name": "pqc:risk_execution_rank", "value": str(rec["execution_rank"])},
                ])
        cbom_file.write_text(json.dumps(cbom, indent=2), encoding="utf-8")

        for ref in df["bom_ref"]:
            transition_asset_state(cbom_path, ref, "Scored")

    df.to_csv(output_csv, index=False)
    return df


if __name__ == "__main__":
    ranked_df = run_risk_quantification(cbom_path="cbom.json", crqc_horizon_q_years=2.0)
    display_cols = [
        "execution_rank",
        "bom_ref",
        "primitive",
        "location",
        "D_plus_T",
        "mosca_violated",
        "MPS",
        "priority_tier",
        "daily_throughput_gb",
    ]
    print("==========================================================================================")
    print("  PHASE 3: MOSCA'S THEOREM & MIGRATION PRIORITY SCORE (MPS) RANKING (Q = 2.0 YEARS)")
    print("==========================================================================================")
    print(ranked_df[display_cols].to_string(index=False))
    print("\n[OK] Exported prioritized queue -> risk_prioritization_report.csv")
    print("[OK] Transitioned all CBOM assets in cbom.json -> State: 'Scored'")