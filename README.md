# agilityctl

**Automated, policy-driven Post-Quantum Cryptography (PQC) discovery, migration, and lifecycle management CLI.**

`agilityctl` bridges the PQC migration lifecycle (**Discovery & CycloneDX 1.6+ CBOM**) and the cryptographic key management lifecycle (**Provision → Distribute → Operate → Rotate → Zeroize & Destroy**) into one open-source, auditable command-line tool.

---

## Standards Alignment
- **NIST FIPS 203** (`ML-KEM-768`), **FIPS 204** (`ML-DSA-65`), **FIPS 205** (`SLH-DSA`)
- **NIST SP 800-57** (`DISCOVERED → PRE_ACTIVATION → ACTIVE → DEACTIVATED → DESTROYED`)
- **NIST SP 800-130** (Key Metadata Binding) & **NIST SP 800-88** (Cryptographic Erasure / Zeroization)
- **CycloneDX 1.6+** CBOM Schema

---

## Installation

```bash
git clone [https://github.com/](https://github.com/)Pravinthiran/enterprise-pqc-lifecycle-framework.git
cd enterprise-pqc-lifecycle-framework
python -m venv venv

# Windows PowerShell:
.\venv\Scripts\Activate.ps1
# Linux / macOS:
# source venv/bin/activate

pip install -e .