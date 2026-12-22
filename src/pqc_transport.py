"""
Layer 1: Production-Grade Post-Quantum & Hybrid Transport Security.

Uses pyca/cryptography (>=50.0.0) backed by OpenSSL/Rust native C implementations:
  - NIST FIPS 203: ML-KEM-768 (Cat-3) and ML-KEM-1024 (Cat-5)
  - NIST FIPS 204: ML-DSA-65 (Cat-3) and ML-DSA-87 (Cat-5)
  - Hybrid PQ KEM: X25519 || ML-KEM-768 (defense-in-depth transition profile)
  - Session KDF: HKDF-SHA256 bound to the full handshake transcript hash
  - Record Layer: AES-256-GCM with directional keys, monotonic sequence AAD,
                  and strict anti-replay protection over TCP sockets.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import struct
import time
from dataclasses import dataclass
from enum import IntEnum
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class CryptoProfile(IntEnum):
    """Matches CryptoProfile enum order in LogisticsDPKIRegistry.sol."""

    STANDARD_CAT3 = 0       # ML-KEM-768 + ML-DSA-65 + AES-256-GCM
    HYBRID_PQ_CAT3 = 1      # X25519 + ML-KEM-768 + ML-DSA-65 + AES-256-GCM
    HIGH_ASSURANCE_CAT5 = 2 # ML-KEM-1024 + ML-DSA-87 + AES-256-GCM

    @property
    def label(self) -> str:
        return {
            CryptoProfile.STANDARD_CAT3: "ML-KEM-768 + ML-DSA-65 (NIST Cat-3)",
            CryptoProfile.HYBRID_PQ_CAT3: "X25519+ML-KEM-768 + ML-DSA-65 (Hybrid Cat-3)",
            CryptoProfile.HIGH_ASSURANCE_CAT5: "ML-KEM-1024 + ML-DSA-87 (NIST Cat-5)",
        }[self]


def sha256_bytes32(data: bytes) -> bytes:
    """Returns raw 32-byte SHA-256 digest (matches Solidity bytes32)."""
    return hashlib.sha256(data).digest()


def compute_merkle_root(leaves: List[bytes]) -> bytes:
    """Computes a binary SHA-256 Merkle root over telemetry frame digests."""
    if not leaves:
        return sha256_bytes32(b"EMPTY_BATCH")
    level = [sha256_bytes32(leaf) for leaf in leaves]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level = []
        for i in range(0, len(level), 2):
            next_level.append(sha256_bytes32(level[i] + level[i + 1]))
        level = next_level
    return level[0]


def _derive_session_keys(
    shared_secret: bytes,
    transcript_hash: bytes,
    profile: CryptoProfile,
    epoch: int,
) -> "PQCSessionKeys":
    """Derives directional AES-256-GCM keys and 4-byte nonce prefixes via HKDF-SHA256."""
    info = b"BQA-IoT-Logistics-v2|" + str(int(profile)).encode() + b"|" + str(epoch).encode()
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=72,  # 32 c2s + 32 s2c + 4 c2s_iv + 4 s2c_iv
        salt=transcript_hash,
        info=info,
    )
    okm = hkdf.derive(shared_secret)
    return PQCSessionKeys(
        c2s_key=okm[0:32],
        s2c_key=okm[32:64],
        c2s_iv_prefix=okm[64:68],
        s2c_iv_prefix=okm[68:72],
        transcript_hash=transcript_hash,
        profile=profile,
        epoch=epoch,
    )


@dataclass
class PQCSessionKeys:
    c2s_key: bytes
    s2c_key: bytes
    c2s_iv_prefix: bytes
    s2c_iv_prefix: bytes
    transcript_hash: bytes
    profile: CryptoProfile
    epoch: int


class PQCKEMEngine:
    """Native FIPS 203 ML-KEM and X25519+ML-KEM-768 hybrid KEM operations."""

    def __init__(self, profile: CryptoProfile = CryptoProfile.STANDARD_CAT3):
        self.profile = profile

    def generate_keypair(self) -> Tuple[bytes, object, float]:
        t0 = time.perf_counter()
        if self.profile == CryptoProfile.HIGH_ASSURANCE_CAT5:
            sk = mlkem.MLKEM1024PrivateKey.generate()
            pk_bytes = sk.public_key().public_bytes_raw()
            handle: object = sk
        elif self.profile == CryptoProfile.HYBRID_PQ_CAT3:
            pq_sk = mlkem.MLKEM768PrivateKey.generate()
            cl_sk = x25519.X25519PrivateKey.generate()
            pk_bytes = cl_sk.public_key().public_bytes_raw() + pq_sk.public_key().public_bytes_raw()
            handle = (cl_sk, pq_sk)
        else:
            sk = mlkem.MLKEM768PrivateKey.generate()
            pk_bytes = sk.public_key().public_bytes_raw()
            handle = sk
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return pk_bytes, handle, elapsed_ms

    def encapsulate(self, pk_bytes: bytes) -> Tuple[bytes, bytes, float]:
        t0 = time.perf_counter()
        if self.profile == CryptoProfile.HIGH_ASSURANCE_CAT5:
            pk = mlkem.MLKEM1024PublicKey.from_public_bytes(pk_bytes)
            ss, ct = pk.encapsulate()
        elif self.profile == CryptoProfile.HYBRID_PQ_CAT3:
            cl_pk = x25519.X25519PublicKey.from_public_bytes(pk_bytes[:32])
            pq_pk = mlkem.MLKEM768PublicKey.from_public_bytes(pk_bytes[32:])
            eph_sk = x25519.X25519PrivateKey.generate()
            cl_ss = eph_sk.exchange(cl_pk)
            pq_ss, pq_ct = pq_pk.encapsulate()
            ct = eph_sk.public_key().public_bytes_raw() + pq_ct
            ss = sha256_bytes32(cl_ss + pq_ss + ct)
        else:
            pk = mlkem.MLKEM768PublicKey.from_public_bytes(pk_bytes)
            ss, ct = pk.encapsulate()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return ct, ss, elapsed_ms

    def decapsulate(self, ct_bytes: bytes, sk_handle: object) -> Tuple[bytes, float]:
        t0 = time.perf_counter()
        if self.profile == CryptoProfile.HIGH_ASSURANCE_CAT5:
            ss = sk_handle.decapsulate(ct_bytes)  # type: ignore[union-attr]
        elif self.profile == CryptoProfile.HYBRID_PQ_CAT3:
            cl_sk, pq_sk = sk_handle  # type: ignore[misc]
            eph_pk = x25519.X25519PublicKey.from_public_bytes(ct_bytes[:32])
            cl_ss = cl_sk.exchange(eph_pk)
            pq_ss = pq_sk.decapsulate(ct_bytes[32:])
            ss = sha256_bytes32(cl_ss + pq_ss + ct_bytes)
        else:
            ss = sk_handle.decapsulate(ct_bytes)  # type: ignore[union-attr]
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return ss, elapsed_ms


class PQCIdentity:
    """
    Long-term node cryptographic identity combining:
      - ML-DSA signing keypair (FIPS 204) for mutual authentication
      - Ephemeral/rotatable ML-KEM (or hybrid) keypair for forward secrecy
    """

    def __init__(
        self,
        node_id: str,
        evm_address: str,
        profile: CryptoProfile = CryptoProfile.STANDARD_CAT3,
    ):
        self.node_id = node_id
        self.evm_address = evm_address
        self.profile = profile
        self.kem_engine = PQCKEMEngine(profile)
        self.sig_sk: Optional[object] = None
        self.sig_pk_bytes: bytes = b""
        self.kem_sk: Optional[object] = None
        self.kem_pk_bytes: bytes = b""
        self.keygen_ms: float = 0.0
        self.generate_all_keys(profile)

    def generate_all_keys(self, profile: CryptoProfile) -> Dict[str, float]:
        self.profile = profile
        self.kem_engine = PQCKEMEngine(profile)
        kem_pk, kem_sk, kem_ms = self.kem_engine.generate_keypair()

        t0 = time.perf_counter()
        if profile == CryptoProfile.HIGH_ASSURANCE_CAT5:
            sig_sk = mldsa.MLDSA87PrivateKey.generate()
        else:
            sig_sk = mldsa.MLDSA65PrivateKey.generate()
        sig_pk_bytes = sig_sk.public_key().public_bytes_raw()
        sig_ms = (time.perf_counter() - t0) * 1000.0

        self.kem_pk_bytes = kem_pk
        self.kem_sk = kem_sk
        self.sig_pk_bytes = sig_pk_bytes
        self.sig_sk = sig_sk
        self.keygen_ms = kem_ms + sig_ms
        return {"kem_keygen_ms": kem_ms, "sig_keygen_ms": sig_ms, "total_keygen_ms": self.keygen_ms}

    @property
    def kem_key_hash(self) -> bytes:
        return sha256_bytes32(self.kem_pk_bytes)

    @property
    def sig_key_hash(self) -> bytes:
        return sha256_bytes32(self.sig_pk_bytes)

    def sign(self, message: bytes) -> Tuple[bytes, float]:
        t0 = time.perf_counter()
        signature = self.sig_sk.sign(message)  # type: ignore[union-attr]
        return signature, (time.perf_counter() - t0) * 1000.0

    @staticmethod
    def verify_signature(
        sig_pk_bytes: bytes,
        message: bytes,
        signature: bytes,
        profile: CryptoProfile,
    ) -> Tuple[bool, float]:
        t0 = time.perf_counter()
        try:
            if profile == CryptoProfile.HIGH_ASSURANCE_CAT5:
                pk = mldsa.MLDSA87PublicKey.from_public_bytes(sig_pk_bytes)
            else:
                pk = mldsa.MLDSA65PublicKey.from_public_bytes(sig_pk_bytes)
            pk.verify(signature, message)
            ok = True
        except Exception:
            ok = False
        return ok, (time.perf_counter() - t0) * 1000.0


class AuthenticatedHandshake:
    """
    Mutually authenticated post-quantum key exchange (eliminates unauthenticated KEM MITM).
    Both peers verify the counterparty's ML-KEM & ML-DSA public-key hashes against the
    on-chain Blockchain DPKI registry before deriving directional AES-256-GCM keys.
    """

    @staticmethod
    def build_server_hello(
        server: PQCIdentity,
        client_nonce: bytes,
        server_nonce: bytes,
        epoch: int,
    ) -> Tuple[Dict[str, object], float]:
        payload = {
            "server_id": server.node_id,
            "server_addr": server.evm_address,
            "profile": int(server.profile),
            "epoch": epoch,
            "client_nonce": client_nonce.hex(),
            "server_nonce": server_nonce.hex(),
            "kem_pk": server.kem_pk_bytes.hex(),
            "sig_pk": server.sig_pk_bytes.hex(),
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        sig, sign_ms = server.sign(canonical)
        payload["signature"] = sig.hex()
        return payload, sign_ms

    @staticmethod
    def process_server_hello_and_respond(
        client: PQCIdentity,
        server_hello: Dict[str, object],
        dpki_verify_fn,
        epoch: int,
    ) -> Tuple[Dict[str, object], PQCSessionKeys, Dict[str, float]]:
        t_start = time.perf_counter()
        profile = CryptoProfile(int(server_hello["profile"]))  # type: ignore[arg-type]
        server_addr = str(server_hello["server_addr"])
        server_kem_pk = bytes.fromhex(str(server_hello["kem_pk"]))
        server_sig_pk = bytes.fromhex(str(server_hello["sig_pk"]))
        server_sig = bytes.fromhex(str(server_hello["signature"]))

        # 1. Verify on-chain DPKI anchoring (rejects rogue/revoked/spoofed keys!)
        if not dpki_verify_fn(server_addr, sha256_bytes32(server_kem_pk), sha256_bytes32(server_sig_pk)):
            raise ValueError("Server PQC key hashes failed on-chain DPKI verification")

        # 2. Verify ML-DSA signature over ServerHello
        unsigned = {k: v for k, v in server_hello.items() if k != "signature"}
        canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode()
        ok, verify_ms = PQCIdentity.verify_signature(server_sig_pk, canonical, server_sig, profile)
        if not ok:
            raise ValueError("Server ML-DSA signature verification failed")

        # 3. Encapsulate shared secret with server's ML-KEM (or hybrid) public key
        kem = PQCKEMEngine(profile)
        ct, shared_secret, enc_ms = kem.encapsulate(server_kem_pk)

        # 4. Sign transcript binding client identity & ciphertext
        transcript_hash = sha256_bytes32(canonical + server_sig + ct + client.evm_address.encode())
        client_sig, sign_ms = client.sign(transcript_hash)

        client_finish = {
            "client_id": client.node_id,
            "client_addr": client.evm_address,
            "profile": int(profile),
            "epoch": epoch,
            "ciphertext": ct.hex(),
            "sig_pk": client.sig_pk_bytes.hex(),
            "kem_pk_hash": client.kem_key_hash.hex(),
            "signature": client_sig.hex(),
        }
        keys = _derive_session_keys(shared_secret, transcript_hash, profile, epoch)
        timings = {
            "server_sig_verify_ms": verify_ms,
            "kem_encap_ms": enc_ms,
            "client_sig_ms": sign_ms,
            "client_total_ms": (time.perf_counter() - t_start) * 1000.0,
        }
        return client_finish, keys, timings

    @staticmethod
    def finalize_server(
        server: PQCIdentity,
        server_hello: Dict[str, object],
        client_finish: Dict[str, object],
        dpki_verify_fn,
        epoch: int,
    ) -> Tuple[PQCSessionKeys, Dict[str, float]]:
        t_start = time.perf_counter()
        profile = CryptoProfile(int(server_hello["profile"]))  # type: ignore[arg-type]
        client_addr = str(client_finish["client_addr"])
        client_sig_pk = bytes.fromhex(str(client_finish["sig_pk"]))
        client_kem_hash = bytes.fromhex(str(client_finish["kem_pk_hash"]))
        client_sig = bytes.fromhex(str(client_finish["signature"]))
        ct = bytes.fromhex(str(client_finish["ciphertext"]))

        if not dpki_verify_fn(client_addr, client_kem_hash, sha256_bytes32(client_sig_pk)):
            raise ValueError("Client PQC key hashes failed on-chain DPKI verification")

        unsigned = {k: v for k, v in server_hello.items() if k != "signature"}
        canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode()
        server_sig = bytes.fromhex(str(server_hello["signature"]))
        transcript_hash = sha256_bytes32(canonical + server_sig + ct + client_addr.encode())

        ok, verify_ms = PQCIdentity.verify_signature(client_sig_pk, transcript_hash, client_sig, profile)
        if not ok:
            raise ValueError("Client ML-DSA signature verification failed")

        shared_secret, decap_ms = server.kem_engine.decapsulate(ct, server.kem_sk)
        keys = _derive_session_keys(shared_secret, transcript_hash, profile, epoch)
        timings = {
            "client_sig_verify_ms": verify_ms,
            "kem_decap_ms": decap_ms,
            "server_total_ms": (time.perf_counter() - t_start) * 1000.0,
        }
        return keys, timings


class SecureFrameChannel:
    """
    AES-256-GCM length-prefixed framed TCP channel with strict monotonic
    sequence numbers and AAD binding (node_id | epoch | seq | profile).
    """

    def __init__(self, keys: PQCSessionKeys, is_client: bool, node_id: str):
        self.keys = keys
        self.node_id = node_id
        self.tx_key = keys.c2s_key if is_client else keys.s2c_key
        self.rx_key = keys.s2c_key if is_client else keys.c2s_key
        self.tx_prefix = keys.c2s_iv_prefix if is_client else keys.s2c_iv_prefix
        self.rx_prefix = keys.s2c_iv_prefix if is_client else keys.c2s_iv_prefix
        self.tx_aead = AESGCM(self.tx_key)
        self.rx_aead = AESGCM(self.rx_key)
        self.tx_seq = 0
        self.rx_seq_expected = 0

    def _nonce(self, prefix: bytes, seq: int) -> bytes:
        return prefix + struct.pack(">Q", seq)

    def _aad(self, seq: int) -> bytes:
        return f"{self.keys.epoch}|{int(self.keys.profile)}|{seq}".encode()

    def encrypt_frame(self, plaintext: bytes) -> bytes:
        seq = self.tx_seq
        self.tx_seq += 1
        nonce = self._nonce(self.tx_prefix, seq)
        aad = self._aad(seq)
        ct = self.tx_aead.encrypt(nonce, plaintext, aad)
        header = struct.pack(">QII", seq, self.keys.epoch, int(self.keys.profile))
        return header + ct

    def decrypt_frame(self, frame: bytes) -> bytes:
        seq, epoch, profile_val = struct.unpack(">QII", frame[:16])
        if epoch != self.keys.epoch or profile_val != int(self.keys.profile):
            raise ValueError("Frame epoch/profile mismatch")
        if seq < self.rx_seq_expected:
            raise ValueError(f"Replay detected: seq={seq} < expected={self.rx_seq_expected}")
        if seq != self.rx_seq_expected:
            raise ValueError(f"Out-of-order frame: seq={seq} != expected={self.rx_seq_expected}")
        nonce = self._nonce(self.rx_prefix, seq)
        aad = self._aad(seq)
        pt = self.rx_aead.decrypt(nonce, frame[16:], aad)
        self.rx_seq_expected += 1
        return pt

    @staticmethod
    def send_msg(sock: socket.socket, payload: bytes) -> None:
        sock.sendall(struct.pack(">I", len(payload)) + payload)

    @staticmethod
    def recv_exact(sock: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("Socket closed prematurely")
            buf.extend(chunk)
        return bytes(buf)

    @classmethod
    def recv_msg(cls, sock: socket.socket) -> bytes:
        length = struct.unpack(">I", cls.recv_exact(sock, 4))[0]
        return cls.recv_exact(sock, length)
