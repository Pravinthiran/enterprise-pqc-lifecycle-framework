```mermaid
flowchart TD
    Start(["START: policy.yaml + Legacy Repo<br/>RSA-2048, ECDSA-P256, SHA-1, X.509 Certs"]) --> S1

    subgraph S1 ["STAGE 1: agilityctl discover"]
        direction TB
        S1A["Static AST parser + pyOpenSSL X.509 scanner<br/>(ignores decoys)"]
        S1B["Output CycloneDX 1.6+ CBOM (cbom.json)"]
        S1C["Mosca's Theorem: D + T >= Q<br/>Compute MPS (0–100) & Tiers 1–4"]
        S1D["Audit State: DISCOVERED → SCORED"]
        S1A --> S1B --> S1C --> S1D
    end

    S1 --> S2

    subgraph S2 ["STAGE 2: agilityctl provision"]
        direction TB
        S2A["Read high-MPS assets from cbom.json"]
        S2B["Mint NIST PQC/Hybrid keys via native C liboqs<br/>• Track A (KEM): X25519 + ML-KEM-768 (FIPS 203)<br/>• Track B (Sig): ML-DSA-65 (FIPS 204) / SLH-DSA (FIPS 205)"]
        S2C["Attach NIST SP 800-130 metadata<br/>(owner, cryptoperiod, usage mask)"]
        S2D["Audit State: PRE_ACTIVATION"]
        S2A --> S2B --> S2C --> S2D
    end

    S2 --> S3

    subgraph S3 ["STAGE 3: agilityctl distribute"]
        direction TB
        S3A["Envelope-wrap minted PQC keys"]
        S3B["Inject into runtime memory keyring<br/>(zero plaintext on disk)"]
        S3C["Trigger graceful service reload"]
        S3D["Audit State: ACTIVE"]
        S3A --> S3B --> S3C --> S3D
    end

    S3 --> S4

    subgraph S4 ["STAGE 4: agilityctl operate (3-Gate Enforcement + Telemetry)"]
        direction TB
        S4A["Run live crypto ops; track latency (ms), bytes, CPU/RAM (psutil)"]
        S4B["Gate 1: Role Match (KEM vs. Signature)"]
        S4C["Gate 2: Network MTU / Middlebox Cap<br/>(1,150 B perimeter / 4 KB–8 KB internal)"]
        S4D["Gate 3: Latency SLA Ceiling (<= 5.0 ms)"]
        S4A --> S4B --> S4C --> S4D
    end

    S4 --> Gate{"ALL 3 GATES<br/>PASSED?"}

    Gate -- YES --> Commit["<b>Commit PQC Migration</b><br/>• Keep PQC/Hybrid active<br/>• Exit 0"]
    Gate -- NO --> Rollback["<b>Atomic Rollback</b><br/>• Restore classical fallback<br/>• Log exact root cause<br/>• Exit 2 (with --strict)"]

    Commit --> S5
    Rollback --> S5

    subgraph S5 ["STAGE 5: agilityctl rotate"]
        direction TB
        S5A["Dual-version overlap:<br/>v2 → ACTIVE | v1 → DEACTIVATED"]
        S5B["Keep v1 decrypt/verify-only during overlap window<br/>(zero downtime)"]
        S5C["Rehearse atomic rollback for safety verification"]
        S5D["Audit State: DEACTIVATED (v1) / ACTIVE (v2)"]
        S5A --> S5B --> S5C --> S5D
    end

    S5 --> S6

    subgraph S6 ["STAGE 6: agilityctl destroy"]
        direction TB
        S6A["Publish revocation update (CRL) for retired v1 keys"]
        S6B["Overwrite v1 key buffers with zeros<br/>(NIST SP 800-88 zeroization)"]
        S6C["Emit signed destruction receipts for compliance"]
        S6D["Audit State: DESTROYED"]
        S6A --> S6B --> S6C --> S6D
    end

    S6 --> Gov

    subgraph Gov ["VERIFICATION & GOVERNANCE"]
        direction TB
        G1["agilityctl audit — Verify SHA-256 hash chain<br/>in lifecycle_audit.jsonl"]
        G2["agilityctl dashboard — Streamlit UI for CBOM,<br/>Mosca heatmap, telemetry & lifecycle"]
    end
```
