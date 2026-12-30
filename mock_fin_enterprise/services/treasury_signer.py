from cryptography.hazmat.primitives.asymmetric import ec

def generate_settlement_signing_key():
    # TP-03: Quantum-vulnerable elliptic curve signature
    return ec.generate_private_key(ec.SECP256R1())
