"""
Real Cryptographic & Transport Benchmark Suite.
Compares:
  - Legacy Classical: RSA-3072 (OAEP-SHA256), ECDH-P256, X25519, ECDSA-P256
  - NIST FIPS 203: ML-KEM-768 (Cat-3), ML-KEM-1024 (Cat-5)
  - Hybrid PQ: X25519 + ML-KEM-768
  - NIST FIPS 204: ML-DSA-44 (Cat-2), ML-DSA-65 (Cat-3), ML-DSA-87 (Cat-5)
  - Authenticated Handshake (Server + Client) across all 3 CryptoProfiles
  - AES-256-GCM IoT Payload Encryption Latency & Throughput
"""

from __future__ import annotations

import json
import os
import statistics
import sys
import time
from typing import Callable, Dict, List

import numpy as np
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.pqc_transport import (
    AuthenticatedHandshake,
    CryptoProfile,
    PQCKEMEngine,
    PQCIdentity,
)


def _stats(samples_ms: List[float]) -> Dict[str, float]:
    arr = np.array(samples_ms, dtype=float)
    return {
        "mean_ms": float(arr.mean()),
        "std_ms": float(arr.std(ddof=1)) if len(arr) > 1 else 0.0,
        "p50_ms": float(np.percentile(arr, 50)),
        "p95_ms": float(np.percentile(arr, 95)),
        "min_ms": float(arr.min()),
        "max_ms": float(arr.max()),
        "trials": int(len(arr)),
    }


def _bench_kem(name: str, trial_fn: Callable[[], tuple], n_warmup: int, n_trials: int) -> Dict:
    for _ in range(n_warmup):
        trial_fn()
    kg_l, enc_l, dec_l = [], [], []
    pk_b = ct_b = ss_b = 0
    for _ in range(n_trials):
        t_kg, t_enc, t_dec, pk_b, ct_b, ss_b = trial_fn()
        kg_l.append(t_kg)
        enc_l.append(t_enc)
        dec_l.append(t_dec)
    return {
        "algorithm": name,
        "keygen": _stats(kg_l),
        "encap_or_enc": _stats(enc_l),
        "decap_or_dec": _stats(dec_l),
        "pk_bytes": pk_b,
        "ct_bytes": ct_b,
        "shared_secret_bytes": ss_b,
    }


def _bench_sig(name: str, trial_fn: Callable[[bytes], tuple], msg: bytes, n_warmup: int, n_trials: int) -> Dict:
    for _ in range(n_warmup):
        trial_fn(msg)
    kg_l, sg_l, vf_l = [], [], []
    pk_b = sig_b = 0
    for _ in range(n_trials):
        t_kg, t_sg, t_vf, pk_b, sig_b = trial_fn(msg)
        kg_l.append(t_kg)
        sg_l.append(t_sg)
        vf_l.append(t_vf)
    return {
        "algorithm": name,
        "keygen": _stats(kg_l),
        "sign": _stats(sg_l),
        "verify": _stats(vf_l),
        "pk_bytes": pk_b,
        "sig_bytes": sig_b,
    }


def run_crypto_benchmarks(out_dir: str) -> Dict:
    os.makedirs(out_dir, exist_ok=True)
    msg = b'{"vehicle":"TRUCK-042","lat":37.7749,"lon":-122.4194,"temp_c":3.8,"ts":1734861000}'

    print("[CRYPTO] Benchmarking KEM / Key Exchange algorithms...")
    kem_results = []

    # RSA-3072 (fewer trials due to slow keygen)
    def rsa3072_trial():
        secret = os.urandom(32)
        oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        t0 = time.perf_counter()
        sk = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        t1 = time.perf_counter()
        pk = sk.public_key()
        t2 = time.perf_counter()
        ct = pk.encrypt(secret, oaep)
        t3 = time.perf_counter()
        pt = sk.decrypt(ct, oaep)
        t4 = time.perf_counter()
        assert pt == secret
        from cryptography.hazmat.primitives import serialization
        pk_len = len(pk.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
        return (t1 - t0) * 1000, (t3 - t2) * 1000, (t4 - t3) * 1000, pk_len, len(ct), len(pt)

    kem_results.append(_bench_kem("RSA-3072 (OAEP)", rsa3072_trial, n_warmup=2, n_trials=25))

    # ECDH-P256
    def ecdh_trial():
        t0 = time.perf_counter()
        sk_r = ec.generate_private_key(ec.SECP256R1())
        t1 = time.perf_counter()
        pk_r = sk_r.public_key()
        t2 = time.perf_counter()
        sk_s = ec.generate_private_key(ec.SECP256R1())
        ss_s = sk_s.exchange(ec.ECDH(), pk_r)
        t3 = time.perf_counter()
        pk_s = sk_s.public_key()
        ss_r = sk_r.exchange(ec.ECDH(), pk_s)
        t4 = time.perf_counter()
        assert ss_s == ss_r
        from cryptography.hazmat.primitives import serialization
        pk_len = len(pk_r.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint))
        return (t1 - t0) * 1000, (t3 - t2) * 1000, (t4 - t3) * 1000, pk_len, pk_len, len(ss_r)

    kem_results.append(_bench_kem("ECDH-P256", ecdh_trial, n_warmup=10, n_trials=200))

    # X25519
    def x25519_trial():
        t0 = time.perf_counter()
        sk_r = x25519.X25519PrivateKey.generate()
        t1 = time.perf_counter()
        pk_r = sk_r.public_key()
        t2 = time.perf_counter()
        sk_s = x25519.X25519PrivateKey.generate()
        ss_s = sk_s.exchange(pk_r)
        t3 = time.perf_counter()
        ss_r = sk_r.exchange(sk_s.public_key())
        t4 = time.perf_counter()
        assert ss_s == ss_r
        return (t1 - t0) * 1000, (t3 - t2) * 1000, (t4 - t3) * 1000, 32, 32, len(ss_r)

    kem_results.append(_bench_kem("X25519", x25519_trial, n_warmup=10, n_trials=200))

    # ML-KEM-768, Hybrid X25519+ML-KEM-768, ML-KEM-1024
    for prof, label in [
        (CryptoProfile.STANDARD_CAT3, "ML-KEM-768 (FIPS 203)"),
        (CryptoProfile.HYBRID_PQ_CAT3, "Hybrid X25519+ML-KEM-768"),
        (CryptoProfile.HIGH_ASSURANCE_CAT5, "ML-KEM-1024 (FIPS 203)"),
    ]:
        eng = PQCKEMEngine(prof)

        def pqc_trial(e=eng):
            pk_b, sk_h, t_kg = e.generate_keypair()
            ct, ss1, t_enc = e.encapsulate(pk_b)
            ss2, t_dec = e.decapsulate(ct, sk_h)
            assert ss1 == ss2
            return t_kg, t_enc, t_dec, len(pk_b), len(ct), len(ss1)

        kem_results.append(_bench_kem(label, pqc_trial, n_warmup=15, n_trials=200))

    print("[CRYPTO] Benchmarking Digital Signature algorithms...")
    sig_results = []

    def ecdsa_trial(m):
        from cryptography.hazmat.primitives import serialization
        t0 = time.perf_counter()
        sk = ec.generate_private_key(ec.SECP256R1())
        t1 = time.perf_counter()
        pk = sk.public_key()
        t2 = time.perf_counter()
        sig = sk.sign(m, ec.ECDSA(hashes.SHA256()))
        t3 = time.perf_counter()
        pk.verify(sig, m, ec.ECDSA(hashes.SHA256()))
        t4 = time.perf_counter()
        pk_len = len(pk.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint))
        return (t1 - t0) * 1000, (t3 - t2) * 1000, (t4 - t3) * 1000, pk_len, len(sig)

    sig_results.append(_bench_sig("ECDSA-P256", ecdsa_trial, msg, n_warmup=10, n_trials=200))

    for cls_priv, name in [
        (mldsa.MLDSA44PrivateKey, "ML-DSA-44 (FIPS 204)"),
        (mldsa.MLDSA65PrivateKey, "ML-DSA-65 (FIPS 204)"),
        (mldsa.MLDSA87PrivateKey, "ML-DSA-87 (FIPS 204)"),
    ]:
        def mldsa_trial(m, c=cls_priv):
            t0 = time.perf_counter()
            sk = c.generate()
            t1 = time.perf_counter()
            pk = sk.public_key()
            t2 = time.perf_counter()
            sig = sk.sign(m)
            t3 = time.perf_counter()
            pk.verify(sig, m)
            t4 = time.perf_counter()
            return (t1 - t0) * 1000, (t3 - t2) * 1000, (t4 - t3) * 1000, len(pk.public_bytes_raw()), len(sig)

        sig_results.append(_bench_sig(name, mldsa_trial, msg, n_warmup=10, n_trials=150))

    print("[CRYPTO] Benchmarking mutually authenticated handshake profiles...")
    handshake_results = []
    for prof in [CryptoProfile.STANDARD_CAT3, CryptoProfile.HYBRID_PQ_CAT3, CryptoProfile.HIGH_ASSURANCE_CAT5]:
        srv = PQCIdentity("FLEET-CENTER", "0x1111111111111111111111111111111111111111", prof)
        cli = PQCIdentity("TRUCK-042", "0x2222222222222222222222222222222222222222", prof)
        always_ok = lambda *a: True
        hs_times = []
        wire_bytes = 0
        for ep in range(1, 51):
            t0 = time.perf_counter()
            hello, _ = AuthenticatedHandshake.build_server_hello(srv, os.urandom(32), os.urandom(32), ep)
            finish, ck, _ = AuthenticatedHandshake.process_server_hello_and_respond(cli, hello, always_ok, ep)
            sk_s, _ = AuthenticatedHandshake.finalize_server(srv, hello, finish, always_ok, ep)
            dt = (time.perf_counter() - t0) * 1000.0
            assert ck.c2s_key == sk_s.c2s_key and ck.s2c_key == sk_s.s2c_key
            hs_times.append(dt)
            if ep == 1:
                wire_bytes = len(json.dumps(hello).encode()) + len(json.dumps(finish).encode())
        handshake_results.append({
            "profile": prof.name,
            "label": prof.label,
            "latency": _stats(hs_times),
            "json_wire_bytes": wire_bytes,
            "kem_pk_bytes": len(srv.kem_pk_bytes),
            "sig_pk_bytes": len(srv.sig_pk_bytes),
        })

    print("[CRYPTO] Benchmarking AES-256-GCM symmetric record layer...")
    aes_results = []
    key = os.urandom(32)
    aead = AESGCM(key)
    aad = b"epoch=1|profile=0"
    for psize, pname in [(128, "GPS Telemetry (128 B)"), (512, "Cargo Manifest (512 B)"), (4096, "Batch Frame (4 KB)")]:
        payload = os.urandom(psize)
        enc_t, dec_t = [], []
        for i in range(500):
            nonce = i.to_bytes(12, "big")
            t0 = time.perf_counter()
            ct = aead.encrypt(nonce, payload, aad)
            t1 = time.perf_counter()
            pt = aead.decrypt(nonce, ct, aad)
            t2 = time.perf_counter()
            assert len(pt) == psize
            enc_t.append((t1 - t0) * 1000.0)
            dec_t.append((t2 - t1) * 1000.0)
        mean_enc_ms = statistics.mean(enc_t)
        throughput_mbps = (psize * 8) / (mean_enc_ms * 1000.0)  # Mbps
        aes_results.append({
            "payload": pname,
            "size_bytes": psize,
            "encrypt": _stats(enc_t),
            "decrypt": _stats(dec_t),
            "encrypt_throughput_mbps": float(throughput_mbps),
        })

    summary = {
        "kem_comparison": kem_results,
        "signature_comparison": sig_results,
        "authenticated_handshakes": handshake_results,
        "aes256_gcm": aes_results,
    }
    out_path = os.path.join(out_dir, "crypto_benchmarks.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"[CRYPTO] Saved real benchmarks -> {out_path}")
    return summary


if __name__ == "__main__":
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    run_crypto_benchmarks(os.path.join(root, "results", "tables"))
