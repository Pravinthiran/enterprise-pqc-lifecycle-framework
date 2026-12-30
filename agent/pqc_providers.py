import os
from abc import ABC, abstractmethod
from dataclasses import dataclass
import oqs
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


@dataclass
class HandshakeTelemetry:
    provider_name: str
    public_key_bytes: int
    ciphertext_bytes: int
    shared_secret_bytes: int
    quantum_resistant: bool


class KeyExchangeProvider(ABC):
    """Abstract provider interface decoupling upstream services from KEM implementations."""

    @property
    @abstractmethod
    def name(self) -> str:
        pass

    @abstractmethod
    def execute_handshake(self, peer_max_payload_bytes: int = 65535) -> HandshakeTelemetry:
        pass


class ClassicalX25519Provider(KeyExchangeProvider):
    """Classical baseline X25519 ECDH key exchange (Quantum-Vulnerable)."""

    @property
    def name(self) -> str:
        return "X25519-Classical"

    def execute_handshake(self, peer_max_payload_bytes: int = 65535) -> HandshakeTelemetry:
        client_priv = x25519.X25519PrivateKey.generate()
        server_priv = x25519.X25519PrivateKey.generate()

        client_pub = client_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        server_pub = server_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

        if len(client_pub) > peer_max_payload_bytes:
            raise ConnectionError(f"Peer rejected handshake payload ({len(client_pub)}B > {peer_max_payload_bytes}B)")

        ss_client = client_priv.exchange(x25519.X25519PublicKey.from_public_bytes(server_pub))
        ss_server = server_priv.exchange(x25519.X25519PublicKey.from_public_bytes(client_pub))
        assert ss_client == ss_server

        return HandshakeTelemetry(
            provider_name=self.name,
            public_key_bytes=len(client_pub),
            ciphertext_bytes=len(server_pub),
            shared_secret_bytes=len(ss_client),
            quantum_resistant=False,
        )


class PureMLKEMProvider(KeyExchangeProvider):
    """NIST FIPS 203 ML-KEM native C liboqs Key Encapsulation wrapper."""

    def __init__(self, variant: str = "ML-KEM-768"):
        self.variant = variant

    @property
    def name(self) -> str:
        return f"{self.variant} (FIPS 203)"

    def execute_handshake(self, peer_max_payload_bytes: int = 65535) -> HandshakeTelemetry:
        with oqs.KeyEncapsulation(self.variant) as client, oqs.KeyEncapsulation(self.variant) as server:
            pub_key = client.generate_keypair()
            if len(pub_key) > peer_max_payload_bytes:
                raise ConnectionError(
                    f"Peer middlebox rejected {self.variant} public key ({len(pub_key)}B > {peer_max_payload_bytes}B)"
                )

            ciphertext, ss_server = server.encap_secret(pub_key)
            if len(ciphertext) > peer_max_payload_bytes:
                raise ConnectionError(
                    f"Peer middlebox rejected {self.variant} ciphertext ({len(ciphertext)}B > {peer_max_payload_bytes}B)"
                )

            ss_client = client.decap_secret(ciphertext)
            assert ss_client == ss_server

            return HandshakeTelemetry(
                provider_name=self.name,
                public_key_bytes=len(pub_key),
                ciphertext_bytes=len(ciphertext),
                shared_secret_bytes=len(ss_client),
                quantum_resistant=True,
            )


class HybridX25519MLKEMProvider(KeyExchangeProvider):
    """
    Hybrid X25519 + ML-KEM-768 Key Exchange combining classical ECDH and NIST FIPS 203
    shared secrets via HKDF-SHA256 for dual classical/post-quantum assurance.
    """

    def __init__(self, kem_variant: str = "ML-KEM-768"):
        self.kem_variant = kem_variant

    @property
    def name(self) -> str:
        return f"Hybrid-X25519+{self.kem_variant}"

    def execute_handshake(self, peer_max_payload_bytes: int = 65535) -> HandshakeTelemetry:
        # 1. Classical X25519 Ephemeral Exchange
        c_x25519 = x25519.X25519PrivateKey.generate()
        s_x25519 = x25519.X25519PrivateKey.generate()
        c_x_pub = c_x25519.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        s_x_pub = s_x25519.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

        # 2. Native C liboqs ML-KEM Exchange
        with oqs.KeyEncapsulation(self.kem_variant) as client_kem, oqs.KeyEncapsulation(self.kem_variant) as server_kem:
            c_pq_pub = client_kem.generate_keypair()
            total_init_bytes = len(c_x_pub) + len(c_pq_pub)

            if total_init_bytes > peer_max_payload_bytes:
                raise ConnectionError(
                    f"Peer rejected Hybrid ClientHello ({total_init_bytes}B > {peer_max_payload_bytes}B MTU/buffer limit)"
                )

            pq_ct, ss_pq_server = server_kem.encap_secret(c_pq_pub)
            ss_pq_client = client_kem.decap_secret(pq_ct)

        ss_cl_client = c_x25519.exchange(x25519.X25519PublicKey.from_public_bytes(s_x_pub))
        ss_cl_server = s_x25519.exchange(x25519.X25519PublicKey.from_public_bytes(c_x_pub))

        # 3. HKDF-SHA256 Combiner: HKDF(SS_classical || SS_pqc)
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"pqc-cbom-hybrid-x25519-mlkem768",
        )
        combined_client = hkdf.derive(ss_cl_client + ss_pq_client)

        hkdf_verify = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"pqc-cbom-hybrid-x25519-mlkem768",
        )
        combined_server = hkdf_verify.derive(ss_cl_server + ss_pq_server)
        assert combined_client == combined_server

        return HandshakeTelemetry(
            provider_name=self.name,
            public_key_bytes=total_init_bytes,
            ciphertext_bytes=len(s_x_pub) + len(pq_ct),
            shared_secret_bytes=len(combined_client),
            quantum_resistant=True,
        )


class SignatureProvider(ABC):
    """Abstract signature interface decoupling transaction signing from algorithm specifics."""

    @property
    @abstractmethod
    def name(self) -> str:
        pass

    @abstractmethod
    def sign_and_verify(self, message: bytes, peer_max_payload_bytes: int = 65535) -> dict:
        pass


class ClassicalECDSASignatureProvider(SignatureProvider):
    """Classical ECDSA-P256 signature provider (Quantum-Vulnerable)."""

    @property
    def name(self) -> str:
        return "ECDSA-P256-Classical"

    def sign_and_verify(self, message: bytes, peer_max_payload_bytes: int = 65535) -> dict:
        priv = ec.generate_private_key(ec.SECP256R1())
        pub = priv.public_key()
        sig = priv.sign(message, ec.ECDSA(hashes.SHA256()))
        pub_bytes = pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

        if len(sig) > peer_max_payload_bytes:
            raise ConnectionError(f"Verifier rejected ECDSA signature ({len(sig)}B > {peer_max_payload_bytes}B)")

        pub.verify(sig, message, ec.ECDSA(hashes.SHA256()))
        return {
            "provider": self.name,
            "public_key_bytes": len(pub_bytes),
            "signature_bytes": len(sig),
            "verified": True,
            "quantum_resistant": False,
        }


class LibOQSSignatureProvider(SignatureProvider):
    """Native C liboqs digital signature wrapper supporting ML-DSA (FIPS 204) and SLH-DSA (FIPS 205)."""

    def __init__(self, mechanism: str = "ML-DSA-65"):
        enabled = oqs.get_enabled_sig_mechanisms()
        if "SLH" in mechanism.upper():
            mechanism = "SLH_DSA_PURE_SHAKE_128F"
        if mechanism not in enabled:
            raise ValueError(f"Signature mechanism '{mechanism}' not enabled in liboqs")
        self.mechanism = mechanism

    @property
    def name(self) -> str:
        upper = self.mechanism.upper()
        standard = "FIPS 204" if "ML-DSA" in upper else "FIPS 205" if "SLH_DSA" in upper else "PQC"
        return f"{self.mechanism} ({standard})"

    def sign_and_verify(self, message: bytes, peer_max_payload_bytes: int = 65535) -> dict:
        with oqs.Signature(self.mechanism) as signer:
            pub_key = signer.generate_keypair()
            signature = signer.sign(message)

            if len(signature) > peer_max_payload_bytes:
                raise ConnectionError(
                    f"Verifier/middlebox rejected {self.mechanism} signature payload "
                    f"({len(signature)}B > {peer_max_payload_bytes}B buffer limit)"
                )

            with oqs.Signature(self.mechanism) as verifier:
                is_valid = verifier.verify(message, signature, pub_key)

            assert is_valid, f"Signature verification failed for {self.mechanism}"
            return {
                "provider": self.name,
                "public_key_bytes": len(pub_key),
                "signature_bytes": len(signature),
                "verified": is_valid,
                "quantum_resistant": True,
            }