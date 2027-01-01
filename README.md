# Enterprise PQC Lifecycle & Crypto-Agility Framework (`agilityctl`)

[![agilityctl CI & PQC Gate](https://github.com/Pravinthiran/enterprise-pqc-lifecycle-framework/actions/workflows/ci.yml/badge.svg)](https://github.com/Pravinthiran/enterprise-pqc-lifecycle-framework/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)
![Python](https://img.shields.io/badge/python-3.11-blue.svg)
![Standards](https://img.shields.io/badge/NIST-FIPS%20203%20%7C%20204%20%7C%20205-green.svg)

An end-to-end, policy-driven **Post-Quantum Cryptography (PQC) lifecycle management and crypto-agility framework** addressing *Harvest-Now, Decrypt-Later (HNDL)* risk across enterprise and financial infrastructures.

Instead of treating discovery, risk scoring, and cryptographic migration as disconnected tools, `agilityctl` unifies all **6 NIST SP 800-57 lifecycle stages**—from AST/X.509 discovery and CycloneDX 1.6 CBOM generation through Mosca risk scoring, live `liboqs` key minting, envelope-wrapped distribution, dual-version rotation, atomic rollback, and NIST SP 800-88 cryptographic zeroization.

---

## Architecture

```text
[Source Code & X.509 Certs]
            │
            ▼
┌──────────────────────────────────────────────────────────┐
│ 1. Discovery & Inventory (agent/discovery_daemon.py)     │
│    • Python AST static scanner + X.509/pyOpenSSL scanner │
│    • Output: CycloneDX 1.6 cbom.json [DISCOVERED]        │
└──────────────────────────┬───────────────────────────────┘
                           ▼
┌──────────────────────────────────────────────────────────┐
│ 2. Risk & Policy Engine (control_plane/ & policy.yaml)   │
│    • Mosca's Theorem (D + T ≥ Q) & weighted MPS (0–100)  │
│    • Tiering: Tier 1 Immediate → Tier 4 Long Tail        │
└──────────────────────────┬───────────────────────────────┘
                           ▼
┌──────────────────────────────────────────────────────────┐
│ 3. Crypto-Agility & Lifecycle Orchestrator (agilityctl)  │
│    • Provision (FIPS 203/204/205 via native liboqs)      │
│    • Distribute (ephemeral KEK envelope wrap)            │
│    • Operate (Gate 2 MTU & Gate 3 latency guardrails)    │
│    • Rotate (dual-version v1/v2 + atomic rollback)       │
│    • Destroy (CRL revocation + NIST SP 800-88 zeroize)   │
└──────────────────────────┬───────────────────────────────┘
                           ▼
  [Hash-Chained Audit Ledger]  +  [Floci S3 / AWS KMS (Terraform)]