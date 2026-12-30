import os
import time
from typing import Any
import psutil

from agility_router import CryptoAgilityRouter
from pqc_providers import (
    ClassicalECDSASignatureProvider,
    ClassicalX25519Provider,
    HybridX25519MLKEMProvider,
    KeyExchangeProvider,
    LibOQSSignatureProvider,
    PureMLKEMProvider,
)


def _measure_provider_metrics(provider: Any, iterations: int = 25) -> dict[str, Any]:
    """Benchmarks mean latency (ms), payload size (bytes), RSS memory delta (MB), and CPU %."""
    proc = psutil.Process(os.getpid())
    proc.cpu_percent(interval=None)  # prime CPU counter
    mem_before_mb = proc.memory_info().rss / (1024 * 1024)

    pk_bytes = 0
    aux_bytes = 0  # ciphertext or signature bytes

    t0 = time.perf_counter()
    for _ in range(iterations):
        if isinstance(provider, KeyExchangeProvider):
            res = provider.execute_handshake(peer_max_payload_bytes=65535)
            pk_bytes = res.public_key_bytes
            aux_bytes = res.ciphertext_bytes
        else:
            res = provider.sign_and_verify(
                b"SWIFT-ISO20022-BENCHMARK-PAYLOAD",
                peer_max_payload_bytes=65535,
            )
            pk_bytes = res["public_key_bytes"]
            aux_bytes = res["signature_bytes"]
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    mem_after_mb = proc.memory_info().rss / (1024 * 1024)
    cpu_pct = proc.cpu_percent(interval=None)

    mean_latency_ms = round(elapsed_ms / iterations, 4)
    ops_per_sec = round(1000.0 / mean_latency_ms, 1) if mean_latency_ms > 0 else 0.0
    total_wire_bytes = pk_bytes + aux_bytes

    return {
        "provider_name": provider.name,
        "mean_latency_ms": mean_latency_ms,
        "ops_per_sec": ops_per_sec,
        "public_key_bytes": pk_bytes,
        "aux_bytes": aux_bytes,
        "total_wire_bytes": total_wire_bytes,
        "rss_memory_mb": round(mem_after_mb, 2),
        "rss_delta_mb": round(max(0.0, mem_after_mb - mem_before_mb), 3),
        "cpu_percent": round(cpu_pct, 1),
    }


def execute_instrumented_swap(
    bom_ref: str,
    target_mode: str,
    cbom_path: str = "cbom.json",
) -> dict[str, Any]:
    """
    Executes an autonomous policy-driven migration via CryptoAgilityRouter and returns
    empirical before/after deltas for latency, wire payload expansion, RAM, CPU, and CBOM state.
    """
    is_kem = "KEM" in target_mode.upper()
    baseline_provider = ClassicalX25519Provider() if is_kem else ClassicalECDSASignatureProvider()

    mode_upper = target_mode.upper()
    if mode_upper == "HYBRID-ML-KEM-768":
        target_provider = HybridX25519MLKEMProvider("ML-KEM-768")
    elif mode_upper == "PURE-ML-KEM-768":
        target_provider = PureMLKEMProvider("ML-KEM-768")
    elif mode_upper == "ML-DSA-65":
        target_provider = LibOQSSignatureProvider("ML-DSA-65")
    elif mode_upper == "SLH-DSA":
        target_provider = LibOQSSignatureProvider("SLH-DSA")
    else:
        raise ValueError(f"Unknown target mode: {target_mode}")

    # 1. Measure Classical Baseline vs. Target PQC Provider
    baseline_metrics = _measure_provider_metrics(baseline_provider, iterations=25)
    target_metrics = _measure_provider_metrics(target_provider, iterations=25)

    # 2. Execute Autonomous Policy-Driven Swap / Rollback via Phase 4 Router
    router = CryptoAgilityRouter(cbom_path=cbom_path)
    swap_event = router.migrate_asset(
        bom_ref=bom_ref,
        target_mode=target_mode,
    )

    latency_delta_ms = round(target_metrics["mean_latency_ms"] - baseline_metrics["mean_latency_ms"], 4)
    byte_expansion_ratio = round(
        target_metrics["total_wire_bytes"] / max(1, baseline_metrics["total_wire_bytes"]), 2
    )

    return {
        "swap_event": swap_event,
        "baseline": baseline_metrics,
        "target": target_metrics,
        "deltas": {
            "latency_delta_ms": latency_delta_ms,
            "wire_bytes_added": target_metrics["total_wire_bytes"] - baseline_metrics["total_wire_bytes"],
            "expansion_factor": byte_expansion_ratio,
            "rss_delta_mb": target_metrics["rss_delta_mb"],
            "cpu_percent": target_metrics["cpu_percent"],
        },
    }