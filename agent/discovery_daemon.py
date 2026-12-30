import json
import subprocess
import sys
from pathlib import Path
from control_plane.audit_log import AuditLog


def run_discovery_cycle(policy: dict) -> dict:
    """
    Runs Stage 1 (Discovery & Inventory):
      1. Invokes agent/cbom_compiler.py (AST + X.509 -> CycloneDX 1.6+ cbom.json)
      2. Invokes control_plane/risk_engine.py (Mosca D+T>=Q + MPS scoring)
      3. Records every discovered/scored asset in the NIST SP 800-57 audit log
    """
    cbom_path = Path(policy.get("cbom", {}).get("path", "cbom.json"))
    audit = AuditLog(policy.get("cbom", {}).get("audit_log_path", "lifecycle_audit.jsonl"))

    agent_dir = Path(__file__).resolve().parent
    if str(agent_dir) not in sys.path:
        sys.path.insert(0, str(agent_dir))

    from agent import cbom_compiler
    from control_plane import risk_engine

    # 1. Compile CBOM (static AST + X.509 dynamic scan)
    compiled = False
    for fn_name in ("main", "compile_cbom", "build_cbom", "run_cbom_compiler"):
        if hasattr(cbom_compiler, fn_name):
            getattr(cbom_compiler, fn_name)()
            compiled = True
            break

    if not compiled:
        # Fallback: run cbom_compiler.py directly as __main__
        subprocess.run(
            [sys.executable, str(agent_dir / "cbom_compiler.py")],
            check=True,
        )

    # 2. Run Mosca + MPS risk scoring
    if hasattr(risk_engine, "run_risk_quantification"):
        risk_engine.run_risk_quantification()
    elif hasattr(risk_engine, "main"):
        risk_engine.main()

    # 3. Record every asset in the tamper-evident audit ledger
    if not cbom_path.exists():
        return {"assets_found": 0, "cbom_path": str(cbom_path)}

    data = json.loads(cbom_path.read_text(encoding="utf-8"))
    components = data.get("components", [])

    for comp in components:
        bom_ref = comp.get("bom-ref", "unknown")
        state = comp.get("pqc:lifecycle_state", "DISCOVERED")
        audit.record(
            asset_id=bom_ref,
            stage="1. Discovery & Inventory",
            state="DISCOVERED",
            details={
                "name": comp.get("name"),
                "mps": comp.get("pqc:mps"),
                "mosca_violated": comp.get("pqc:mosca_violated"),
                "lifecycle_state": state,
            },
        )

    return {"assets_found": len(components), "cbom_path": str(cbom_path)}