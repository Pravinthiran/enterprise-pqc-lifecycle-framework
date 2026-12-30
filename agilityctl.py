#!/usr/bin/env python3
"""
agilityctl — Enterprise Post-Quantum Cryptography (PQC) Lifecycle & Migration CLI.

Aligned with NIST SP 800-57, SP 800-130, SP 800-88, FIPS 203/204/205,
and CycloneDX 1.6+ CBOM schemas.
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

from control_plane.audit_log import AuditLog

try:
    import yaml
except ImportError:
    yaml = None

__version__ = "2.0.0"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_POLICY_FAIL = 2


def load_policy(path: str = "policy.yaml") -> dict:
    p = Path(path)
    if not p.exists():
        print(f"[ERROR] Policy file not found: {path}", file=sys.stderr)
        sys.exit(EXIT_ERROR)
    if not yaml:
        print("[ERROR] PyYAML is not installed. Run: pip install PyYAML", file=sys.stderr)
        sys.exit(EXIT_ERROR)
    return yaml.safe_load(p.read_text(encoding="utf-8")) or {}


def emit(data: dict, message: str, as_json: bool = False) -> None:
    if as_json:
        print(json.dumps(data, indent=2))
    else:
        print(message)


def cmd_init(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    audit_path = policy.get("cbom", {}).get("audit_log_path", "lifecycle_audit.jsonl")
    if args.dry_run:
        emit({"status": "dry-run", "audit_log": audit_path}, f"[DRY-RUN] Would initialize {audit_path}", args.json)
        return EXIT_OK

    audit = AuditLog(audit_path)
    entry = audit.record(
        asset_id="system:control_plane",
        stage="0. Control Plane",
        state="ACTIVE",
        details={"policy": args.policy, "action": "framework_initialized", "version": __version__},
    )
    emit(
        {"status": "initialized", "policy": args.policy, "audit_hash": entry["entry_hash"][:16]},
        f"[OK] Framework initialized. Audit hash: {entry['entry_hash'][:16]}...",
        args.json,
    )
    return EXIT_OK


def cmd_status(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    cbom_path = Path(policy.get("cbom", {}).get("path", "cbom.json"))
    audit_path = policy.get("cbom", {}).get("audit_log_path", "lifecycle_audit.jsonl")

    assets_count = 0
    if cbom_path.exists():
        data = json.loads(cbom_path.read_text(encoding="utf-8"))
        assets_count = len(data.get("components", []))

    ok, count = AuditLog(audit_path).verify_chain()
    payload = {
        "version": __version__,
        "policy_loaded": bool(policy),
        "policy_path": args.policy,
        "cbom_present": cbom_path.exists(),
        "cbom_path": str(cbom_path),
        "assets_in_cbom": assets_count,
        "audit_valid": ok,
        "audit_entries": count,
    }
    msg = (
        f"=== Enterprise PQC Lifecycle Framework Status (v{__version__}) ===\n"
        f"Policy loaded : {'YES' if policy else 'NO'} ({args.policy})\n"
        f"CBOM present  : {'YES' if cbom_path.exists() else 'NO'} ({cbom_path})\n"
        f"Assets in CBOM: {assets_count}\n"
        f"Audit chain   : {'VALID' if ok else 'TAMPERED'} ({count} entries)"
    )
    emit(payload, msg, args.json)
    return EXIT_OK if ok else EXIT_POLICY_FAIL


def cmd_audit(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    ok, count = AuditLog(policy.get("cbom", {}).get("audit_log_path", "lifecycle_audit.jsonl")).verify_chain()
    status = "VALID (Integrity Verified)" if ok else "INVALID (Chain Broken)"
    emit(
        {"audit_valid": ok, "entries": count},
        f"Audit Log Check: {status} — {count} state transitions logged.",
        args.json,
    )
    return EXIT_OK if ok else EXIT_POLICY_FAIL


def cmd_discover(args: argparse.Namespace) -> int:
    from agent.discovery_daemon import run_discovery_cycle

    policy = load_policy(args.policy)
    if args.dry_run:
        emit({"status": "dry-run", "stage": "discover"}, "[DRY-RUN] Would run AST + X.509 discovery & Mosca scoring.", args.json)
        return EXIT_OK

    if not args.json:
        print("[*] Running Section 1: Discovery & Inventory (AST + X.509 -> CBOM -> Mosca MPS)...")
    result = run_discovery_cycle(policy)
    emit(result, f"[OK] Discovery complete: {result['assets_found']} assets cataloged in {result['cbom_path']}", args.json)
    return EXIT_OK


def cmd_provision(args: argparse.Namespace) -> int:
    from agent.key_provisioner import run_provisioning_cycle

    policy = load_policy(args.policy)
    if args.dry_run:
        emit({"status": "dry-run", "stage": "provision"}, "[DRY-RUN] Would mint FIPS 203/204 keys via liboqs.", args.json)
        return EXIT_OK

    if not args.json:
        print("[*] Running Section 2: Generation & Provisioning (liboqs FIPS 203/204 + NIST SP 800-130)...")
    result = run_provisioning_cycle(policy)
    emit(result, f"[OK] Provisioned {result['keys_minted']} keys -> {result['store_path']}", args.json)
    return EXIT_OK


def cmd_distribute(args: argparse.Namespace) -> int:
    from agent.key_distributor import run_distribution_cycle

    policy = load_policy(args.policy)
    if args.dry_run:
        emit({"status": "dry-run", "stage": "distribute"}, "[DRY-RUN] Would wrap & inject keys into runtime keyring.", args.json)
        return EXIT_OK

    if not args.json:
        print("[*] Running Section 3: Distribution & Injection (Wrapped Delivery + Hot Reload)...")
    result = run_distribution_cycle(policy)
    emit(result, f"[OK] Distributed & injected {result['keys_injected']} keys -> {result['keyring_path']}", args.json)
    return EXIT_OK


def cmd_operate(args: argparse.Namespace) -> int:
    from agent.active_ops import run_active_operations

    policy = load_policy(args.policy)
    if args.dry_run:
        emit({"status": "dry-run", "stage": "operate"}, "[DRY-RUN] Would run active crypto ops & Gate 2/3 guardrails.", args.json)
        return EXIT_OK

    if not args.json:
        print("[*] Running Section 4: Active Operational Use (Telemetry + Gate 2/3 Guardrails)...")
    result = run_active_operations(policy)
    emit(
        result,
        f"[OK] Executed {result['ops_executed']} active ops "
        f"(Passed: {result['passed']}, Guardrail Alerts: {result['alerts']}) -> {result['telemetry_path']}",
        args.json,
    )
    return EXIT_POLICY_FAIL if (result["alerts"] > 0 and args.strict) else EXIT_OK


def cmd_rotate(args: argparse.Namespace) -> int:
    from agent.key_rotator import run_rotation_cycle

    policy = load_policy(args.policy)
    if args.dry_run:
        emit({"status": "dry-run", "stage": "rotate"}, "[DRY-RUN] Would execute dual-version v1/v2 rotation.", args.json)
        return EXIT_OK

    if not args.json:
        print("[*] Running Section 5: Automated Rotation (v1 Deactivated / v2 Active + Rollback Rehearsal)...")
    result = run_rotation_cycle(policy, simulate_rollback=True)
    emit(
        result,
        f"[OK] Rotated {result['assets_rotated']} assets "
        f"(Atomic Rollbacks Rehearsed: {result['rolled_back']}) -> {result['rotated_path']}",
        args.json,
    )
    return EXIT_OK


def cmd_destroy(args: argparse.Namespace) -> int:
    from agent.key_destroyer import run_destruction_cycle

    policy = load_policy(args.policy)
    if args.dry_run:
        emit({"status": "dry-run", "stage": "destroy"}, "[DRY-RUN] Would revoke v1 keys & NIST SP 800-88 zeroize.", args.json)
        return EXIT_OK

    if not args.json:
        print("[*] Running Section 6: Revocation & Cryptographic Destruction (CRL + NIST SP 800-88 Zeroization)...")
    result = run_destruction_cycle(policy)
    emit(
        result,
        f"[OK] Destroyed {result['keys_destroyed']} retired v1 keys "
        f"(CRL -> {result['crl_path']}, Receipts -> {result['receipts_path']})",
        args.json,
    )
    return EXIT_OK


def cmd_dashboard(args: argparse.Namespace) -> int:
    dash_path = Path("control_plane/dashboard/app.py")
    if not dash_path.exists():
        print(f"[ERROR] Dashboard not found at {dash_path}", file=sys.stderr)
        return EXIT_ERROR
    print(f"[*] Launching Streamlit Control Plane ({dash_path})...")
    return subprocess.call([sys.executable, "-m", "streamlit", "run", str(dash_path)])

def cmd_run_all(args: argparse.Namespace) -> int:
    pipeline = [
        ("init", cmd_init),
        ("discover", cmd_discover),
        ("provision", cmd_provision),
        ("distribute", cmd_distribute),
        ("operate", cmd_operate),
        ("rotate", cmd_rotate),
        ("destroy", cmd_destroy),
        ("audit", cmd_audit),
    ]
    results = []
    overall_rc = EXIT_OK

    for name, fn in pipeline:
        if not args.json:
            print(f"\n--- [{name.upper()}] ---")
        rc = fn(args)
        results.append({"stage": name, "exit_code": rc})
        if rc != EXIT_OK:
            overall_rc = rc
            if args.stop_on_fail or rc == EXIT_ERROR:
                break

    if args.json:
        print(json.dumps({"pipeline": results, "exit_code": overall_rc}, indent=2))
    else:
        status = "COMPLETED" if overall_rc == EXIT_OK else f"FINISHED WITH EXIT CODE {overall_rc}"
        print(f"\n[DONE] Full lifecycle pipeline {status}.")
    return overall_rc


def build_parser() -> argparse.ArgumentParser:
    epilog = """
Examples:
  agilityctl init                                  Initialize control plane and audit log
  agilityctl discover --json                       Run discovery and output JSON (for CI/CD)
  agilityctl provision --dry-run                   Preview PQC key minting without writing files
  agilityctl operate --strict                      Exit code 2 if any Gate 2/3 guardrail triggers
  agilityctl run-all --strict --stop-on-fail       Run full lifecycle pipeline end-to-end
  agilityctl dashboard                             Launch the Streamlit governance dashboard

Open-source under Apache-2.0 | Standards: NIST SP 800-57, SP 800-130, SP 800-88, CycloneDX 1.6+
"""
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-p", "--policy", default="policy.yaml", help="Path to policy.yaml (default: policy.yaml)")
    common.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    common.add_argument("--dry-run", action="store_true", help="Preview actions without modifying state or keyrings")

    parser = argparse.ArgumentParser(
        prog="agilityctl",
        description="Unified CLI for the Enterprise Cryptographic Lifecycle & PQC Framework",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        parents=[common],
    )
    parser.add_argument("-v", "--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", required=True, metavar="<command>")

    sub.add_parser("init", parents=[common], help="Initialize control plane and audit log").set_defaults(func=cmd_init)
    sub.add_parser("status", parents=[common], help="Show framework, CBOM, and audit status").set_defaults(func=cmd_status)
    sub.add_parser("audit", parents=[common], help="Verify hash-chained NIST SP 800-57 audit log").set_defaults(func=cmd_audit)
    sub.add_parser("discover", parents=[common], help="Run AST + X.509 discovery, CBOM compile, and Mosca risk scoring").set_defaults(func=cmd_discover)
    sub.add_parser("provision", parents=[common], help="Mint PQC/Hybrid keys with NIST SP 800-130 metadata").set_defaults(func=cmd_provision)
    sub.add_parser("distribute", parents=[common], help="Wrap, inject into memory keyring, and hot-reload services").set_defaults(func=cmd_distribute)

    p_op = sub.add_parser("operate", parents=[common], help="Run active crypto ops with live telemetry and Gate 2/3 guardrails")
    p_op.add_argument("--strict", action="store_true", help="Exit with code 2 if any guardrail alert triggers")
    p_op.set_defaults(func=cmd_operate)

    sub.add_parser("rotate", parents=[common], help="Execute dual-version v1/v2 rotation and atomic rollback rehearsal").set_defaults(func=cmd_rotate)
    sub.add_parser("destroy", parents=[common], help="Revoke retired v1 keys, zeroize memory, and emit destruction receipts").set_defaults(func=cmd_destroy)
    sub.add_parser("dashboard", parents=[common], help="Launch the Streamlit governance dashboard").set_defaults(func=cmd_dashboard)

    p_all = sub.add_parser("run-all", parents=[common], help="Run full lifecycle: init -> discover -> provision -> distribute -> operate -> rotate -> destroy -> audit")
    p_all.add_argument("--strict", action="store_true", help="Return exit code 2 if Gate 2/3 guardrails trigger during operate")
    p_all.add_argument("--stop-on-fail", action="store_true", help="Halt pipeline immediately if any stage returns a non-zero exit code")
    p_all.set_defaults(func=cmd_run_all)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    try:
        sys.exit(args.func(args))
    except KeyboardInterrupt:
        print("\n[ABORTED] Interrupted by user.", file=sys.stderr)
        sys.exit(130)
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(EXIT_ERROR)


if __name__ == "__main__":
    main()