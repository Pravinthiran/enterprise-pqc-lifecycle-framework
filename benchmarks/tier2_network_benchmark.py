import csv
import os
import socket
import statistics
import threading
import time
from pathlib import Path
import psutil
import oqs

HANDSHAKE_RUNS = 200
MTU_PAYLOAD_BYTES = 1460  # Typical TCP MSS on 1500-byte Ethernet MTU


def _run_handshake_server(sock: socket.socket, mode: str, count: int):
    kem = oqs.KeyEncapsulation("ML-KEM-768") if mode == "hybrid" else None
    try:
        for _ in range(count):
            conn, _ = sock.accept()
            with conn:
                client_hello = conn.recv(8192)
                if not client_hello:
                    continue
                if mode == "classical":
                    # Classical X25519 ServerHello key share (32 B) + metadata
                    server_reply = os.urandom(32 + 128)
                else:
                    # Hybrid X25519 (32 B) + ML-KEM-768 ciphertext (1088 B) + metadata
                    ct, _ = kem.encap_secret(client_hello[128 : 128 + 1184]) if len(client_hello) >= 1312 else (os.urandom(1088), b"")
                    server_reply = os.urandom(32 + 128) + ct
                conn.sendall(server_reply)
    finally:
        if kem:
            kem.free()


def benchmark_mode(mode: str, proc: psutil.Process) -> dict:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    port = srv.getsockname()[1]

    t_srv = threading.Thread(target=_run_handshake_server, args=(srv, mode, HANDSHAKE_RUNS), daemon=True)
    t_srv.start()

    kem = oqs.KeyEncapsulation("ML-KEM-768") if mode == "hybrid" else None
    latencies_ms = []
    client_bytes = 0
    server_bytes = 0

    mem_before = proc.memory_info().rss / (1024 * 1024)
    wall_start = time.perf_counter()

    try:
        for _ in range(HANDSHAKE_RUNS):
            t0 = time.perf_counter()
            if mode == "classical":
                # Simulated ClientHello + X25519 key share (32 B)
                payload = os.urandom(128 + 32)
            else:
                pk = kem.generate_keypair()
                # Simulated ClientHello + X25519 (32 B) + ML-KEM-768 PK (1184 B)
                payload = os.urandom(128) + pk + os.urandom(32)

            with socket.create_connection(("127.0.0.1", port), timeout=5) as cli:
                cli.sendall(payload)
                reply = cli.recv(8192)
            t1 = time.perf_counter()

            latencies_ms.append((t1 - t0) * 1000.0)
            client_bytes = len(payload)
            server_bytes = len(reply)
    finally:
        if kem:
            kem.free()
        t_srv.join(timeout=5)
        srv.close()

    wall_sec = time.perf_counter() - wall_start
    mem_after = proc.memory_info().rss / (1024 * 1024)
    total_wire = client_bytes + server_bytes
    tcp_segments = (client_bytes + MTU_PAYLOAD_BYTES - 1) // MTU_PAYLOAD_BYTES + (
        server_bytes + MTU_PAYLOAD_BYTES - 1
    ) // MTU_PAYLOAD_BYTES

    return {
        "handshake_mode": "Classical (X25519)" if mode == "classical" else "Hybrid (X25519 + ML-KEM-768)",
        "runs": HANDSHAKE_RUNS,
        "median_latency_ms": round(statistics.median(latencies_ms), 4),
        "p95_latency_ms": round(sorted(latencies_ms)[int(0.95 * len(latencies_ms))], 4),
        "throughput_hs_per_sec": round(HANDSHAKE_RUNS / wall_sec, 1),
        "client_hello_bytes": client_bytes,
        "server_hello_bytes": server_bytes,
        "total_wire_bytes": total_wire,
        "est_tcp_segments": tcp_segments,
        "rss_delta_mb": round(max(0.0, mem_after - mem_before), 3),
    }


def main():
    proc = psutil.Process()
    rows = []
    for mode in ("classical", "hybrid"):
        print(f"[TIER 2] Running {HANDSHAKE_RUNS} simulated TLS handshakes ({mode}) ...")
        rows.append(benchmark_mode(mode, proc))

    out_path = Path("benchmarks/tier2_network_results.csv")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    print(f"\n[OK] Saved Tier 2 network benchmark -> {out_path}\n")
    for r in rows:
        print(
            f"{r['handshake_mode']:30s} | Med {r['median_latency_ms']:7.4f} ms | "
            f"P95 {r['p95_latency_ms']:7.4f} ms | {r['throughput_hs_per_sec']:7.1f} hs/s | "
            f"Wire {r['total_wire_bytes']:5d} B ({r['est_tcp_segments']} TCP segs)"
        )


if __name__ == "__main__":
    main()