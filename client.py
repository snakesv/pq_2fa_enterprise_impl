#!/usr/bin/env python3
"""
Client Workstation (Alice) in the LAN with Hardware USB Token emulation.
Implements Phase 1 (Registration) and Phase 2 (1-Way / 2-Way Mutual Authentication)
of the Post-Quantum Two-Factor Authentication Scheme.

Usage:
    # Phase 1: Register Alice
    python3 client.py register --host 127.0.0.1 --port 9000 \
        --user Alice --password "Str0ng!Pass#2026" --pin 482916

    # Phase 2: Two-Way Mutual Authentication (with bidirectional Ascon confirmation)
    python3 client.py auth --host 127.0.0.1 --port 9000 --mode 2way \
        --user Alice --password "Str0ng!Pass#2026" --pin 482916

    # Phase 2: One-Way Authentication
    python3 client.py auth --host 127.0.0.1 --port 9000 --mode 1way \
        --user Alice --password "Str0ng!Pass#2026" --pin 482916
"""

from __future__ import annotations

import argparse
import hmac
import os
import secrets
import socket
import struct
import time
from pathlib import Path

from crypto_utils import (
    DEFAULT_DELTA_TS_US,
    HASH_CHAIN_LEN,
    ID_LEN,
    KEY_LEN,
    MLKEM768_EK_LEN,
    MSG_AUTH_EAB,
    MSG_AUTH_EBA,
    MSG_AUTH_M1_1WAY,
    MSG_AUTH_M1_2WAY,
    MSG_AUTH_M2,
    MSG_AUTH_OK_1WAY,
    MSG_ERROR,
    MSG_REG_REQ,
    MSG_REG_RESP,
    TS_LEN,
    ascon_decrypt,
    ascon_encrypt,
    decode_id,
    derive_local_key_KSA,
    derive_root_key_hA,
    encode_id,
    get_backend_info,
    hash_chain,
    hmac_sha3_256,
    mlkem_encap,
    now_us,
    pack_ts,
    recv_frame,
    send_frame,
    unpack_ts,
    validate_password_pin_policy,
    xor_bytes,
)


def run_registration(
    host: str,
    port: int,
    user_id: str,
    password: str,
    pin: str,
    token_path: Path,
    backup_path: Path,
) -> None:
    """Execute Phase 1: User Registration (Steps R1-R6)."""
    validate_password_pin_policy(password, pin)
    id_bytes = encode_id(user_id)

    # Step R1 & R2: Generate Salt and derive root key h_A via 100,000-round PBKDF2
    t0 = time.perf_counter()
    salt = secrets.token_bytes(KEY_LEN)
    h_a = derive_root_key_hA(id_bytes, password, salt)

    # Step R3: Compute fixed-anchor hash chain P_A = H^256(h_A)
    p_a = hash_chain(h_a, HASH_CHAIN_LEN)

    # Transmit {ID_A, P_A} to Server Bob over secure administrative channel
    with socket.create_connection((host, port), timeout=10) as sock:
        send_frame(sock, MSG_REG_REQ, id_bytes + p_a)
        mtype, payload = recv_frame(sock)
        if mtype == MSG_ERROR:
            raise RuntimeError(f"Server registration error: {payload.decode('utf-8', errors='replace')}")
        if mtype != MSG_REG_RESP or len(payload) != MLKEM768_EK_LEN:
            raise RuntimeError("Invalid registration response from server.")
        ek_a = payload

    # Step R5: Derive KS_A = H(CR_A || PIN_A) and encrypt Salt || ek_A with Ascon-128a
    ks_a = derive_local_key_KSA(id_bytes, password, pin)
    c_a = ascon_encrypt(ks_a, salt + ek_a, associated_data=id_bytes, domain=b"TOKEN_CA")

    # Step R6: Store only {ID_A, C_A} on USB Token (1,240 bytes) and backup h_A offline
    token_blob = id_bytes + c_a
    token_path.parent.mkdir(parents=True, exist_ok=True)
    token_path.write_bytes(token_blob)

    backup_path.parent.mkdir(parents=True, exist_ok=True)
    backup_path.write_bytes(h_a)
    os.chmod(backup_path, 0o600)

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    print(f"[Phase 1 | REG OK] User '{user_id}' registered in {elapsed_ms:.2f} ms.")
    print(f"  USB Token saved : {token_path} ({len(token_blob)} bytes: 8B ID + 32B Salt + 1184B ek_A + 16B Tag)")
    print(f"  Backup h_A saved: {backup_path} ({len(h_a)} bytes)")


def run_authentication(
    host: str,
    port: int,
    user_id: str,
    password: str,
    pin: str,
    token_path: Path,
    mode: str = "2way",
    recovery_hA_path: Path | None = None,
    delta_ts_us: int = DEFAULT_DELTA_TS_US,
    server_id: str = "ServerB",
) -> dict:
    """Execute Phase 2: User Authentication (Steps A1, A3, A4)."""
    if not token_path.exists():
        raise FileNotFoundError(f"USB Token file not found: {token_path}")

    token_blob = token_path.read_bytes()
    id_bytes_token = token_blob[:ID_LEN]
    c_a = token_blob[ID_LEN:]
    id_bytes = encode_id(user_id)
    if id_bytes != id_bytes_token:
        raise ValueError("Entered User ID does not match USB Token ID.")

    # Step A1.1: Unlock USB Token locally via Ascon-128a
    t_unlock_start = time.perf_counter()
    ks_a = derive_local_key_KSA(id_bytes, password, pin)
    decrypted = ascon_decrypt(ks_a, c_a, associated_data=id_bytes, domain=b"TOKEN_CA")
    if decrypted is None or len(decrypted) != KEY_LEN + MLKEM768_EK_LEN:
        raise PermissionError("Local Ascon token decryption failed (wrong password, wrong PIN, or tampered token). Aborted locally.")

    salt = decrypted[:KEY_LEN]
    ek_a = decrypted[KEY_LEN:]
    t_ascon_unlock = time.perf_counter() - t_unlock_start

    # Step A1.2: Recompute root key h_A via PBKDF2 (or load from emergency backup)
    t_kdf_start = time.perf_counter()
    if recovery_hA_path is not None:
        h_a = recovery_hA_path.read_bytes()
    else:
        h_a = derive_root_key_hA(id_bytes, password, salt)
    t_kdf_ms = (time.perf_counter() - t_kdf_start) * 1000.0

    # --- Online session cryptographic timing begins here ---
    t_online_start = time.perf_counter()

    # Step A1.3: Pick random 1 < t1 < 256 and compute h1 = H^{t1}(h_A)
    t1 = secrets.randbelow(HASH_CHAIN_LEN - 2) + 2  # in [2, 255]
    h1 = hash_chain(h_a, t1)

    # Step A1.4: ML-KEM-768 encapsulation -> (C1, KS1)
    c1, ks1 = mlkem_encap(ek_a)

    # Step A1.5 & A1.6: Mask C2, compute U1 = t - t1, get ts1, compute MAC1
    c2 = xor_bytes(h1, ks1)
    u1 = HASH_CHAIN_LEN - t1
    u1_bytes = struct.pack("!H", u1)
    ts1 = now_us()
    ts1_bytes = pack_ts(ts1)
    mac1 = hmac_sha3_256(ks1, ts1_bytes + u1_bytes + c1 + c2)

    m1 = id_bytes + ts1_bytes + c1 + c2 + mac1  # 8 + 8 + 1088 + 32 + 32 = 1,168 bytes
    client_online_sec = t_ascon_unlock + (time.perf_counter() - t_online_start)

    two_way = (mode == "2way")
    total_bw = len(m1)

    with socket.create_connection((host, port), timeout=10) as sock:
        send_frame(sock, MSG_AUTH_M1_2WAY if two_way else MSG_AUTH_M1_1WAY, m1)

        if not two_way:
            mtype, resp = recv_frame(sock)
            if mtype != MSG_AUTH_OK_1WAY:
                raise RuntimeError(f"1-Way authentication rejected: {resp.decode('utf-8', errors='replace')}")
            print(
                f"[Phase 2 | 1-Way OK] User='{user_id}' t1={t1} U1={u1} | "
                f"PBKDF2={t_kdf_ms:.2f} ms | Client online={client_online_sec * 1000.0:.4f} ms | "
                f"Bandwidth={total_bw} B"
            )
            return {
                "mode": "1way",
                "kdf_ms": t_kdf_ms,
                "client_online_ms": client_online_sec * 1000.0,
                "bandwidth_bytes": total_bw,
                "session_key_hex": ks1.hex(),
            }

        # Step A3: Receive M2 = {ts2, MAC3} (40 bytes)
        mtype_m2, m2 = recv_frame(sock)
        t_step3 = time.perf_counter()
        if mtype_m2 == MSG_ERROR:
            raise RuntimeError(f"Server rejected M1: {m2.decode('utf-8', errors='replace')}")
        if mtype_m2 != MSG_AUTH_M2 or len(m2) != TS_LEN + KEY_LEN:
            raise RuntimeError("Invalid M2 response from server.")
        total_bw += len(m2)

        ts2_bytes = m2[:TS_LEN]
        mac3 = m2[TS_LEN:]
        ts2 = unpack_ts(ts2_bytes)
        ts_recv2 = now_us()
        if abs(ts_recv2 - ts2) > delta_ts_us:
            raise RuntimeError("Server timestamp ts2 expired.")

        mac4 = hmac_sha3_256(ks1, ts2_bytes + ks1)
        if not hmac.compare_digest(mac4, mac3):
            raise RuntimeError("Server authentication failed (MAC4 != MAC3).")

        # Step A4 (Alice -> Bob): Send E_AB = Ascon(KS1, ID_A || ts2 || Data_AB) (64 bytes)
        data_ab = secrets.token_bytes(32)
        pt_ab = id_bytes + ts2_bytes + data_ab
        e_ab = ascon_encrypt(ks1, pt_ab, associated_data=b"E_AB", domain=b"E_AB")
        client_online_sec += (time.perf_counter() - t_step3)
        total_bw += len(e_ab)
        send_frame(sock, MSG_AUTH_EAB, e_ab)

        # Step A4 (Bob -> Alice): Receive and verify E_BA (64 bytes)
        mtype_eba, e_ba = recv_frame(sock)
        t_step4 = time.perf_counter()
        if mtype_eba == MSG_ERROR:
            raise RuntimeError(f"Server rejected E_AB: {e_ba.decode('utf-8', errors='replace')}")
        if mtype_eba != MSG_AUTH_EBA:
            raise RuntimeError("Invalid E_BA response from server.")
        total_bw += len(e_ba)

        pt_ba = ascon_decrypt(ks1, e_ba, associated_data=b"E_BA", domain=b"E_BA")
        if pt_ba is None or len(pt_ba) < ID_LEN + TS_LEN:
            raise RuntimeError("Ascon verification of E_BA failed.")

        expected_id_b = encode_id(server_id)
        if pt_ba[:ID_LEN] != expected_id_b or pt_ba[ID_LEN : ID_LEN + TS_LEN] != ts1_bytes:
            raise RuntimeError("E_BA server identity or timestamp mismatch.")

        client_online_sec += (time.perf_counter() - t_step4)

    print(
        f"[Phase 2 | 2-Way Mutual Auth OK] User='{user_id}' <-> Server='{server_id}' | t1={t1}, U1={u1}\n"
        f"  Local PBKDF2 (100k rounds) : {t_kdf_ms:.2f} ms\n"
        f"  Client online crypto time  : {client_online_sec * 1000.0:.4f} ms\n"
        f"  Total Phase 2 bandwidth    : {total_bw} bytes (M1=1168B, M2=40B, E_AB=64B, E_BA=64B)\n"
        f"  Shared Session Key KS1     : {ks1.hex()[:32]}..."
    )
    return {
        "mode": "2way",
        "kdf_ms": t_kdf_ms,
        "client_online_ms": client_online_sec * 1000.0,
        "bandwidth_bytes": total_bw,
        "session_key_hex": ks1.hex(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Post-Quantum 2FA Client Workstation (Alice)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_reg = sub.add_parser("register", help="Execute Phase 1 (User Registration)")
    p_reg.add_argument("--host", default="127.0.0.1")
    p_reg.add_argument("--port", type=int, default=9000)
    p_reg.add_argument("--user", required=True, help="User ID (<= 8 bytes)")
    p_reg.add_argument("--password", required=True, help="Password (>= 12 printable ASCII chars)")
    p_reg.add_argument("--pin", required=True, help="6-digit PIN")
    p_reg.add_argument("--token", default="./client_state/usb_token.bin")
    p_reg.add_argument("--backup", default="./client_state/backup_hA.key")

    p_auth = sub.add_parser("auth", help="Execute Phase 2 (User Authentication)")
    p_auth.add_argument("--host", default="127.0.0.1")
    p_auth.add_argument("--port", type=int, default=9000)
    p_auth.add_argument("--user", required=True)
    p_auth.add_argument("--password", required=True)
    p_auth.add_argument("--pin", required=True)
    p_auth.add_argument("--mode", choices=["2way", "1way"], default="2way")
    p_auth.add_argument("--token", default="./client_state/usb_token.bin")
    p_auth.add_argument("--recovery-key", default=None, help="Optional path to backup_hA.key")
    p_auth.add_argument("--server-id", default="ServerB")

    args = parser.parse_args()
    print(f"Backends: {get_backend_info()}")

    if args.cmd == "register":
        run_registration(
            args.host, args.port, args.user, args.password, args.pin,
            Path(args.token), Path(args.backup),
        )
    elif args.cmd == "auth":
        run_authentication(
            args.host, args.port, args.user, args.password, args.pin,
            Path(args.token), mode=args.mode,
            recovery_hA_path=Path(args.recovery_key) if args.recovery_key else None,
            server_id=args.server_id,
        )


if __name__ == "__main__":
    main()
