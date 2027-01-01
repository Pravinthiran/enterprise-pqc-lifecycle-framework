import csv
import statistics
import time
from pathlib import Path
import psutil
import oqs

# Iterations and warm-up for stable median latency measurements
WARMUP_RUNS = 20
ITERATIONS = 100

# Classical reference sizes (bytes) from P-256 ECDH / ECDSA baselines
CLASSICAL_KEM_PUB_BYTES = 33
CLASSICAL_SIG_PUB_BYTES = 33
CLASSICAL_SIG_BYTES = 64

KEMS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
SIGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH_DSA_PURE_SHA2_128F"]


def _median_ms(samples: list[float]) -> float:
    return round(statistics.median(samples) * 1000.0, 4)


def benchmark_kem(alg: str, proc: psutil.Process) -> dict:
    keygen_t, encap_t, decap_t = [], [], []
    pk_len = ct_len = 0

    with oqs.KeyEncapsulation(alg) as kem:
        # Warm-up
        for _ in range(WARMUP_RUNS):
            pk = kem.generate_keypair()
            ct, _ = kem.encap_secret(pk)
            kem.decap_secret(ct)

        mem_before = proc.memory_info().rss / (1024 * 1024)
        for _ in range(ITERATIONS):
            t0 = time.perf_counter()
            pk = kem.generate_keypair()
            t1 = time.perf_counter()
            ct, _ = kem.encap_secret(pk)
            t2 = time.perf_counter()
            kem.decap_secret(ct)
            t3 = time.perf_counter()

            keygen_t.append(t1 - t0)
            encap_t.append(t2 - t1)
            decap_t.append(t3 - t2)
            pk_len, ct_len = len(pk), len(ct)
        mem_after = proc.memory_info().rss / (1024 * 1024)

    total_b = pk_len + ct_len
    return {
        "algorithm": alg,
        "type": "KEM (FIPS 203)",
        "keygen_ms": _median_ms(keygen_t),
        "encap_or_sign_ms": _median_ms(encap_t),
        "decap_or_verify_ms": _median_ms(decap_t),
        "pubkey_bytes": pk_len,
        "ct_or_sig_bytes": ct_len,
        "total_wire_bytes": total_b,
        "overhead_vs_classical": f"{round(pk_len / CLASSICAL_KEM_PUB_BYTES, 1)}x PK",
        "rss_delta_mb": round(max(0.0, mem_after - mem_before), 3),
    }


def benchmark_sig(alg: str, proc: psutil.Process) -> dict:
    msg = b"ISO20022-SWIFT-PQC-BENCHMARK-PAYLOAD"
    keygen_t, sign_t, verify_t = [], [], []
    pk_len = sig_len = 0

    with oqs.Signature(alg) as signer:
        # Warm-up (fewer for slower SLH-DSA)
        warm = 3 if "SLH" in alg else WARMUP_RUNS
        iters = 10 if "SLH" in alg else ITERATIONS

        for _ in range(warm):
            pk = signer.generate_keypair()
            sig = signer.sign(msg)
            signer.verify(msg, sig, pk)

        mem_before = proc.memory_info().rss / (1024 * 1024)
        for _ in range(iters):
            t0 = time.perf_counter()
            pk = signer.generate_keypair()
            t1 = time.perf_counter()
            sig = signer.sign(msg)
            t2 = time.perf_counter()
            signer.verify(msg, sig, pk)
            t3 = time.perf_counter()

            keygen_t.append(t1 - t0)
            sign_t.append(t2 - t1)
            verify_t.append(t3 - t2)
            pk_len, sig_len = len(pk), len(sig)
        mem_after = proc.memory_info().rss / (1024 * 1024)

    total_b = pk_len + sig_len
    return {
        "algorithm": alg,
        "type": "Signature (FIPS 204/205)",
        "keygen_ms": _median_ms(keygen_t),
        "encap_or_sign_ms": _median_ms(sign_t),
        "decap_or_verify_ms": _median_ms(verify_t),
        "pubkey_bytes": pk_len,
        "ct_or_sig_bytes": sig_len,
        "total_wire_bytes": total_b,
        "overhead_vs_classical": f"{round(pk_len / CLASSICAL_SIG_PUB_BYTES, 1)}x PK / {round(sig_len / CLASSICAL_SIG_BYTES, 1)}x Sig",
        "rss_delta_mb": round(max(0.0, mem_after - mem_before), 3),
    }


def main():
    proc = psutil.Process()
    enabled_kems = set(oqs.get_enabled_kem_mechanisms())
    enabled_sigs = set(oqs.get_enabled_sig_mechanisms())

    rows = []
    for kem in KEMS:
        if kem in enabled_kems:
            print(f"[BENCH] Running KEM: {kem} ...")
            rows.append(benchmark_kem(kem, proc))
        else:
            print(f"[SKIP] KEM not enabled in this liboqs build: {kem}")

    for sig in SIGS:
        if sig in enabled_sigs:
            print(f"[BENCH] Running SIG: {sig} ...")
            rows.append(benchmark_sig(sig, proc))
        else:
            # Fallback name check for older liboqs builds (SPHINCS+-SHA2-128f-simple)
            if "SLH" in sig and "SPHINCS+-SHA2-128f-simple" in enabled_sigs:
                alt = "SPHINCS+-SHA2-128f-simple"
                print(f"[BENCH] Running SIG (alias): {alt} ...")
                rows.append(benchmark_sig(alt, proc))
            else:
                print(f"[SKIP] SIG not enabled in this liboqs build: {sig}")

    out_path = Path("benchmarks/tier1_pqc_results.csv")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    print(f"\n[OK] Saved Tier 1 PQC benchmark -> {out_path}\n")
    for r in rows:
        print(
            f"{r['algorithm']:26s} | KeyGen {r['keygen_ms']:7.4f} ms | "
            f"Enc/Sign {r['encap_or_sign_ms']:8.4f} ms | Dec/Ver {r['decap_or_verify_ms']:7.4f} ms | "
            f"PK {r['pubkey_bytes']:5d} B | CT/Sig {r['ct_or_sig_bytes']:6d} B"
        )


if __name__ == "__main__":
    main()