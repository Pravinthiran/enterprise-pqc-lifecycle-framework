import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# DECOY-01: Commented-out legacy import should NOT trigger AST/static scanner
# from cryptography.hazmat.primitives.asymmetric import rsa
# old_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)

def encrypt_ledger_record(plaintext: bytes) -> tuple[bytes, bytes]:
    # DECOY-02: Quantum-resistant symmetric encryption (Grover's only halves bit security -> 128-bit)
    rsa_named_variable_decoy = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(rsa_named_variable_decoy)
    nonce = os.urandom(12)
    return nonce, aesgcm.encrypt(nonce, plaintext, None)
