#!/usr/bin/env python3
"""
Cryptographic Primitive and End-to-End Protocol Benchmark Script.
Reproduces Table 5 (primitive execution times) and Table 6 (Phase 2 online
cryptographic execution times and bandwidth) on the local machine.

Usage:
    python3 benchmark.py --runs 10000 --kdf-runs 50
"""

from __future__ import annotations

import argparse
import platform
import secrets
import time

from crypto_utils import (
    HASH_CHAIN_LEN,
    KEY_LEN,
    ascon_decrypt,
    ascon_encrypt,
    derive_root_key_hA,
    encode_id,
    get_backend_info,
    hmac_sha3_256,
    mlkem_decap,
    mlkem_encap,
    mlkem_keygen_deterministic,
    sha3_256,
)


def bench_op(fn, runs: int) -> float:
    """Return average execution time in milliseconds over `runs` iterations."""
    # Warm-up
    for _ in range(min(50, max(5, runs // 20))):
        fn()
    t0 = time.perf_counter()
    for _ in range(runs):
        fn()
    return ((time.perf_counter() - t0) / runs) * 1000.0


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark PQ-2FA cryptographic primitives and Phase 2")
    parser.add_argument("--runs", type=int, default=10_000, help="Iterations for fast primitives (default: 10000)")
    parser.add_argument("--kdf-runs", type=int, default=30, help="Iterations for 100k-round PBKDF2 (default: 30)")
    args = parser.parse_args()

    print("=== Hardware & Backend Summary ===")
    print(f"Platform : {platform.platform()}")
    print(f"Processor: {platform.processor() or platform.machine()}")
    print(f"Python   : {platform.python_version()}")
    print(f"Backends : {get_backend_info()}\n")

    msg = secrets.token_bytes(64)
    key = secrets.token_bytes(KEY_LEN)
    salt = secrets.token_bytes(KEY_LEN)
    uid = encode_id("Alice")
    d_a = secrets.token_bytes(KEY_LEN)
    z_a = secrets.token_bytes(KEY_LEN)

    ek_a, dk_a = mlkem_keygen_deterministic(d_a, z_a)
    c1, ks1 = mlkem_encap(ek_a)
    ct_ascon = ascon_encrypt(ks1, msg, associated_data=b"E_AB", domain=b"E_AB")

    t_h = bench_op(lambda: sha3_256(msg), args.runs)
    t_mac = bench_op(lambda: hmac_sha3_256(key, msg), args.runs)
    t_ascon_enc = bench_op(lambda: ascon_encrypt(ks1, msg, b"E_AB", b"E_AB"), args.runs)
    t_ascon_dec = bench_op(lambda: ascon_decrypt(ks1, ct_ascon, b"E_AB", b"E_AB"), args.runs)
    t_ascon = 0.5 * (t_ascon_enc + t_ascon_dec)
    t_kdf = bench_op(lambda: derive_root_key_hA(uid, "Str0ng!Pass#2026", salt), args.kdf_runs)
    t_gk = bench_op(lambda: mlkem_keygen_deterministic(d_a, z_a), min(args.runs, 2000))
    t_enc = bench_op(lambda: mlkem_encap(ek_a), min(args.runs, 2000))
    t_dec = bench_op(lambda: mlkem_decap(dk_a, c1), min(args.runs, 2000))

    print(f"{'Symbol':<10} {'Operation':<42} {'Avg Time (ms)':>14}")
    print("-" * 68)
    print(f"{'T_H':<10} {'SHA3-256 hash evaluation':<42} {t_h:>14.4f}")
    print(f"{'T_MAC':<10} {'HMAC-SHA3-256 evaluation':<42} {t_mac:>14.4f}")
    print(f"{'T_Ascon':<10} {'Ascon-128a AEAD enc/dec (avg)':<42} {t_ascon:>14.4f}")
    print(f"{'T_KDF':<10} {'PBKDF2-HMAC-SHA3-256 (c=100,000)':<42} {t_kdf:>14.4f}")
    print(f"{'T_GK':<10} {'ML-KEM-768 GENKEY (deterministic)':<42} {t_gk:>14.4f}")
    print(f"{'T_ENC':<10} {'ML-KEM-768 ENCAP':<42} {t_enc:>14.4f}")
    print(f"{'T_DEC':<10} {'ML-KEM-768 DECAP':<42} {t_dec:>14.4f}")

    # Phase 2 formulas from Section 4.2 (with average hash steps t1 = U1 = 128)
    client_2way_online = 129 * t_h + t_enc + 2 * t_mac + 3 * t_ascon
    client_1way_online = 129 * t_h + t_enc + t_mac + t_ascon
    server_2way = 130 * t_h + t_gk + t_dec + 2 * t_mac + 2 * t_ascon
    server_1way = 130 * t_h + t_gk + t_dec + t_mac

    print("\n=== Phase 2 Estimated Cryptographic Cost on This Machine (t1 = U1 = 128) ===")
    print(f"Client (2-Way, online after h_A) : {client_2way_online:.4f} ms  (+ {t_kdf:.2f} ms local PBKDF2)")
    print(f"Server (2-Way)                   : {server_2way:.4f} ms")
    print(f"Total  (2-Way, online)           : {client_2way_online + server_2way:.4f} ms  | Bandwidth: 1,336 bytes")
    print(f"Client (1-Way, online after h_A) : {client_1way_online:.4f} ms")
    print(f"Server (1-Way)                   : {server_1way:.4f} ms")
    print(f"Total  (1-Way, online)           : {client_1way_online + server_1way:.4f} ms  | Bandwidth: 1,168 bytes")


if __name__ == "__main__":
    main()
