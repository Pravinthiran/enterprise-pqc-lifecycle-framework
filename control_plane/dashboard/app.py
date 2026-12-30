import json
from pathlib import Path
import pandas as pd
import streamlit as st

st.set_page_config(
    page_title="Enterprise PQC Lifecycle Framework",
    layout="wide",
)

st.title("Enterprise Cryptographic Lifecycle & PQC Framework")
st.caption("NIST SP 800-57 | NIST SP 800-130 | NIST SP 800-88 | CycloneDX 1.6+ CBOM | FIPS 203/204/205")

ROOT = Path(__file__).resolve().parents[2]


def load_json(name: str):
    p = ROOT / name
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def load_audit():
    p = ROOT / "lifecycle_audit.jsonl"
    if not p.exists():
        return []
    return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]


cbom = load_json("cbom.json")
telemetry = load_json("active_telemetry.json")
rotated = load_json("rotated_keyring.json")
crl = load_json("crl_revoked.json")
receipts = load_json("destruction_receipts.json")
audit_entries = load_audit()

# Top KPI Summary Row
col1, col2, col3, col4, col5 = st.columns(5)
col1.metric("Discovered Assets", len(cbom.get("components", [])) if cbom else 0)
col2.metric("Active Ops Logged", len(telemetry) if telemetry else 0)
col3.metric("Keys Rotated (v1→v2)", len(rotated) if rotated else 0)
col4.metric("Keys Destroyed (800-88)", len(receipts) if receipts else 0)
col5.metric("Audit Transitions", len(audit_entries))

st.divider()

tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "1. CBOM & Risk",
    "2. Active Telemetry & Guardrails",
    "3. Rotation & Rollbacks",
    "4. CRL & Destruction Receipts",
    "5. NIST Audit Ledger",
])

with tab1:
    st.subheader("CycloneDX 1.6+ Cryptographic Bill of Materials")
    if cbom and cbom.get("components"):
        rows = []
        for c in cbom["components"]:
            rows.append({
                "Asset ID": c.get("bom-ref"),
                "Name": c.get("name"),
                "Type": c.get("type"),
                "MPS": c.get("pqc:mps"),
                "Tier": c.get("pqc:tier"),
                "Mosca Violated": c.get("pqc:mosca_violated"),
            })
        st.dataframe(pd.DataFrame(rows), use_container_width=True)
    else:
        st.info("Run `python agilityctl.py discover` to populate cbom.json.")

with tab2:
    st.subheader("Real-Time Crypto Operations & Gate 2/3 Guardrails")
    if telemetry:
        df_tel = pd.DataFrame(telemetry)
        st.dataframe(
            df_tel[["asset_name", "track", "algorithm", "latency_ms", "payload_bytes", "ram_mb", "gate2_mtu_ok", "gate3_latency_ok", "status"]],
            use_container_width=True,
        )
        st.bar_chart(df_tel.set_index("asset_name")["latency_ms"])
    else:
        st.info("Run `python agilityctl.py operate` to generate active_telemetry.json.")

with tab3:
    st.subheader("Dual-Version Rotation (v1 Deactivated / v2 Active) & Atomic Rollbacks")
    if rotated:
        rows = []
        for pair in rotated:
            v1, v2 = pair["v1"], pair["v2"]
            rows.append({
                "Asset": v2["asset_name"],
                "v1 Key": v1["key_id"],
                "v1 State": v1["state"],
                "v2 Key": v2["key_id"],
                "v2 State": v2["state"],
                "Rolled Back": v2.get("reverted_to_fallback", False),
                "Rollback Reason": v2.get("pqc:rollback_reason", "—"),
            })
        st.dataframe(pd.DataFrame(rows), use_container_width=True)
    else:
        st.info("Run `python agilityctl.py rotate` to generate rotated_keyring.json.")

with tab4:
    st.subheader("CRL Revocation List & NIST SP 800-88 Destruction Receipts")
    if crl:
        st.markdown("**Revoked Keys (CRL)**")
        st.dataframe(pd.DataFrame(crl), use_container_width=True)
    if receipts:
        st.markdown("**Signed Destruction Receipts**")
        flat = [
            {
                "Key ID": r["key_id"],
                "Asset": r["asset_name"],
                "Destroyed At": r["destroyed_at"],
                "Bytes Overwritten": r["zeroization"]["bytes_overwritten"],
                "Verified Zeroized": r["zeroization"]["verified_zeroized"],
                "Receipt SHA-256": r["receipt_sha256"][:24] + "...",
            }
            for r in receipts
        ]
        st.dataframe(pd.DataFrame(flat), use_container_width=True)

with tab5:
    st.subheader("Hash-Chained NIST SP 800-57 Audit Log")
    if audit_entries:
        df_audit = pd.DataFrame([
            {
                "Timestamp": e["timestamp"],
                "Stage": e["stage"],
                "Asset ID": e["asset_id"],
                "NIST State": e["state"],
                "Entry Hash": e["entry_hash"][:16] + "...",
                "Prev Hash": e["prev_hash"][:16] + "...",
            }
            for e in audit_entries
        ])
        st.dataframe(df_audit, use_container_width=True)
    else:
        st.info("No audit entries found yet.")