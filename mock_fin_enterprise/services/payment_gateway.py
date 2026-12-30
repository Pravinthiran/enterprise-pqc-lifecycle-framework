import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa

def legacy_tx_checksum(payload: bytes) -> str:
    # TP-01: Broken collision-resistant hash (NIST deprecated)
    return hashlib.sha1(payload).hexdigest()

def generate_merchant_keypair():
    # TP-02: Quantum-vulnerable asymmetric key exchange (Shor's algorithm)
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
