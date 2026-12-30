import ast
import re
from pathlib import Path
from typing import Any

# Regex patterns strictly for non-Python configuration files
DEPRECATED_CONFIG_PATTERNS = [
    (re.compile(r"\b(SSLv3|TLSv1(\.0|\.1)?)\b", re.IGNORECASE), "Legacy-TLS-Protocol", "deprecated", "TLS 1.3 + ML-KEM-768 Hybrid"),
    (re.compile(r"\b(RC4|DES-CBC3|3DES|NULL-MD5|EXP-)\b", re.IGNORECASE), "Deprecated-Cipher-Suite", "deprecated", "AES-256-GCM"),
]


class PythonCryptoASTVisitor(ast.NodeVisitor):
    """Traverses Python AST nodes to extract active cryptographic primitives and key sizes."""

    def __init__(self, rel_path: str):
        self.rel_path = rel_path
        self.findings: list[dict[str, Any]] = []

    def _resolve_dotted_name(self, node: ast.expr) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            base = self._resolve_dotted_name(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        return ""

    def visit_Call(self, node: ast.Call):
        func_name = self._resolve_dotted_name(node.func)

        # 1. Deprecated Hash Primitives (hashlib.sha1 / hashlib.md5)
        if func_name in {"hashlib.sha1", "hashlib.md5"}:
            algo = func_name.split(".")[1].upper().replace("SHA1", "SHA-1")
            self.findings.append({
                "source_modality": "static-ast",
                "file": self.rel_path,
                "line": node.lineno,
                "primitive": algo,
                "asset_type": "algorithm",
                "cyclone_primitive": "hash",
                "algorithm_family": algo,
                "parameter_set": "160" if algo == "SHA-1" else "128",
                "oid": "1.3.14.3.2.26" if algo == "SHA-1" else "1.2.840.113549.2.5",
                "classical_security_bits": 80 if algo == "SHA-1" else 64,
                "nist_quantum_level": 0,
                "quantum_vulnerable": True,
                "nist_status": "deprecated",
                "exposure_tier": "Internal-Service",
                "pqc_migration_target": "SHA-256 / SHA3-256",
            })

        # 2. Asymmetric RSA Key Generation (extracts hardcoded key_size)
        elif func_name == "rsa.generate_private_key":
            key_size = 2048
            for kw in node.keywords:
                if kw.arg == "key_size" and isinstance(kw.value, ast.Constant):
                    key_size = int(kw.value.value)
            if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                key_size = int(node.args[1].value)

            self.findings.append({
                "source_modality": "static-ast",
                "file": self.rel_path,
                "line": node.lineno,
                "primitive": f"RSA-{key_size}",
                "asset_type": "algorithm",
                "cyclone_primitive": "pke",
                "algorithm_family": "RSA",
                "parameter_set": str(key_size),
                "oid": "1.2.840.113549.1.1.1",
                "classical_security_bits": 112 if key_size == 2048 else 80,
                "nist_quantum_level": 0,
                "quantum_vulnerable": True,
                "nist_status": "quantum-vulnerable",
                "exposure_tier": "Internal-Service",
                "pqc_migration_target": "ML-KEM-768 (FIPS 203)",
            })

        # 3. Elliptic Curve Key Generation (extracts curve identifier)
        elif func_name == "ec.generate_private_key":
            curve = "UNKNOWN"
            if node.args and isinstance(node.args[0], ast.Call):
                curve_call = self._resolve_dotted_name(node.args[0].func)
                if "SECP256R1" in curve_call:
                    curve = "P256"
                elif "SECP384R1" in curve_call:
                    curve = "P384"

            self.findings.append({
                "source_modality": "static-ast",
                "file": self.rel_path,
                "line": node.lineno,
                "primitive": f"ECDSA-{curve}",
                "asset_type": "algorithm",
                "cyclone_primitive": "signature",
                "algorithm_family": "ECDSA",
                "parameter_set": curve,
                "oid": "1.2.840.10045.3.1.7" if curve == "P256" else "",
                "classical_security_bits": 128 if curve == "P256" else 192,
                "nist_quantum_level": 0,
                "quantum_vulnerable": True,
                "nist_status": "quantum-vulnerable",
                "exposure_tier": "Internal-Service",
                "pqc_migration_target": "ML-DSA-65 (FIPS 204)",
            })

        self.generic_visit(node)


def run_static_scan(repo_root: Path) -> list[dict[str, Any]]:
    """Runs AST analysis on .py files and Regex analysis on config files."""
    results: list[dict[str, Any]] = []

    for py_path in sorted(repo_root.rglob("*.py")):
        rel_path = py_path.relative_to(repo_root).as_posix()
        source = py_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=rel_path)
        visitor = PythonCryptoASTVisitor(rel_path)
        visitor.visit(tree)
        results.extend(visitor.findings)

    config_exts = {".conf", ".ini", ".yaml", ".yml", ".env"}
    for cfg_path in sorted(repo_root.rglob("*")):
        if cfg_path.is_file() and cfg_path.suffix.lower() in config_exts:
            rel_path = cfg_path.relative_to(repo_root).as_posix()
            for lineno, line_text in enumerate(cfg_path.read_text(encoding="utf-8").splitlines(), start=1):
                stripped = line_text.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                for pattern, label, status, target in DEPRECATED_CONFIG_PATTERNS:
                    if pattern.search(stripped):
                        results.append({
                            "source_modality": "static-regex",
                            "file": rel_path,
                            "line": lineno,
                            "primitive": label,
                            "asset_type": "protocol",
                            "cyclone_primitive": "other",
                            "algorithm_family": label,
                            "parameter_set": stripped[:40],
                            "oid": "",
                            "classical_security_bits": 0,
                            "nist_quantum_level": 0,
                            "quantum_vulnerable": True,
                            "nist_status": status,
                            "exposure_tier": "Gateway-Config",
                            "pqc_migration_target": target,
                        })

    return results