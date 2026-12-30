import datetime
import socket
from pathlib import Path
from typing import Any
from OpenSSL import crypto, SSL
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec


def _classify_exposure_tier(subject_cn: str) -> str:
    """Assigns architectural exposure tier based on Common Name / endpoint role."""
    cn_lower = subject_cn.lower()
    if any(k in cn_lower for k in ("swift", "gw", "gateway", "edge", "public", "api")):
        return "Tier-1-Perimeter-Gateway"
    return "Tier-2-Internal-mTLS"


def _parse_x509_metadata(x509_obj: crypto.X509, location: str, exposure_override: str | None = None) -> dict[str, Any]:
    """Extracts X.509 metadata using pyOpenSSL and OpenSSL 3 curve introspection."""
    pkey = x509_obj.get_pubkey()
    key_type = pkey.type()
    key_bits = pkey.bits()
    sig_alg = x509_obj.get_signature_algorithm().decode("utf-8", errors="ignore")

    subject_components = dict(x509_obj.get_subject().get_components())
    cn = subject_components.get(b"CN", b"unknown").decode("utf-8", errors="ignore")
    subject_str = ", ".join(f"{k.decode()}={v.decode()}" for k, v in x509_obj.get_subject().get_components())
    issuer_str = ", ".join(f"{k.decode()}={v.decode()}" for k, v in x509_obj.get_issuer().get_components())

    not_before_raw = x509_obj.get_notBefore().decode("utf-8")
    not_after_raw = x509_obj.get_notAfter().decode("utf-8")
    not_before_iso = datetime.datetime.strptime(not_before_raw, "%Y%m%d%H%M%SZ").replace(tzinfo=datetime.timezone.utc).isoformat()
    not_after_iso = datetime.datetime.strptime(not_after_raw, "%Y%m%d%H%M%SZ").replace(tzinfo=datetime.timezone.utc).isoformat()

    if key_type == crypto.TYPE_RSA:
        primitive = f"RSA-{key_bits}"
        family = "RSA"
        param_set = str(key_bits)
        oid = "1.2.840.113549.1.1.1"
        classical_bits = 112 if key_bits == 2048 else 128 if key_bits >= 3072 else 80
        target = "ML-DSA-65 / ML-KEM-768 Hybrid X.509"
    elif key_type == crypto.TYPE_EC:
        crypto_cert = x509.load_pem_x509_certificate(crypto.dump_certificate(crypto.FILETYPE_PEM, x509_obj))
        pub = crypto_cert.public_key()
        curve_name = pub.curve.name.upper() if isinstance(pub, ec.EllipticCurvePublicKey) else f"EC-{key_bits}"
        norm_curve = "P256" if curve_name == "SECP256R1" else curve_name
        primitive = f"ECDSA-{norm_curve}"
        family = "ECDSA"
        param_set = norm_curve
        oid = "1.2.840.10045.3.1.7" if norm_curve == "P256" else ""
        classical_bits = key_bits // 2
        target = "ML-DSA-65 (FIPS 204)"
    else:
        primitive = f"UNKNOWN-KEY-{key_bits}"
        family = "UNKNOWN"
        param_set = str(key_bits)
        oid = ""
        classical_bits = 0
        target = "Manual Review"

    return {
        "source_modality": "dynamic-pyopenssl",
        "file": location,
        "line": 1,
        "primitive": primitive,
        "asset_type": "certificate",
        "cyclone_primitive": "signature",
        "algorithm_family": family,
        "parameter_set": param_set,
        "oid": oid,
        "signature_algorithm": sig_alg,
        "subject": subject_str,
        "issuer": issuer_str,
        "not_valid_before": not_before_iso,
        "not_valid_after": not_after_iso,
        "is_expired": bool(x509_obj.has_expired()),
        "classical_security_bits": classical_bits,
        "nist_quantum_level": 0,
        "quantum_vulnerable": True,
        "nist_status": "quantum-vulnerable",
        "exposure_tier": exposure_override or _classify_exposure_tier(cn),
        "pqc_migration_target": target,
    }


def scan_certificate_files(repo_root: Path) -> list[dict[str, Any]]:
    """Inspects all .pem / .crt X.509 certificates in the target repository using pyOpenSSL."""
    findings: list[dict[str, Any]] = []
    for ext in ("*.pem", "*.crt"):
        for cert_path in sorted(repo_root.rglob(ext)):
            raw_bytes = cert_path.read_bytes()
            if b"BEGIN CERTIFICATE" not in raw_bytes:
                continue
            x509_obj = crypto.load_certificate(crypto.FILETYPE_PEM, raw_bytes)
            rel_path = cert_path.relative_to(repo_root).as_posix()
            findings.append(_parse_x509_metadata(x509_obj, rel_path))
    return findings


def scan_tls_endpoint(host: str, port: int = 443, timeout: float = 3.0) -> list[dict[str, Any]]:
    """Performs an OpenSSL TLS handshake against a network endpoint to inspect live X.509 & cipher metadata."""
    ctx = SSL.Context(SSL.TLS_CLIENT_METHOD)
    ctx.set_verify(SSL.VERIFY_NONE, lambda *args: True)

    sock = socket.create_connection((host, port), timeout=timeout)
    conn = SSL.Connection(ctx, sock)
    conn.set_tlsext_host_name(host.encode("utf-8"))
    conn.set_connect_state()
    conn.do_handshake()

    try:
        protocol_ver = conn.get_protocol_version_name()
        cipher_name = conn.get_cipher_name()
        peer_cert = conn.get_peer_certificate()
        findings = []
        if peer_cert:
            meta = _parse_x509_metadata(
                peer_cert,
                location=f"tls://{host}:{port}",
                exposure_override="Tier-1-Network-Endpoint",
            )
            meta["negotiated_tls_version"] = protocol_ver
            meta["negotiated_cipher_suite"] = cipher_name
            findings.append(meta)
        return findings
    finally:
        conn.shutdown()
        conn.close()    