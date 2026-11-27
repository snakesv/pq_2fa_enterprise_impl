#!/usr/bin/env python3
"""
Authentication Server (Bob) in the DMZ.
Implements Phase 1 (User Registration) and Phase 2 (1-Way / 2-Way Mutual Authentication)
of the Post-Quantum Two-Factor Authentication Scheme (ML-KEM-768, Ascon-128a, SHA3-256).

Usage:
    python3 server.py --host 0.0.0.0 --port 9000 --server-id ServerB
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import secrets
import socket
import struct
import threading
import time
from pathlib import Path
from typing import Dict, Any

from crypto_utils import (
    DEFAULT_DELTA_TS_US,
    HASH_CHAIN_LEN,
    ID_LEN,
    KEY_LEN,
    MLKEM768_CT_LEN,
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
    derive_mlkem_seeds,
    encode_id,
    get_backend_info,
    hmac_sha3_256,
    mlkem_decap,
    mlkem_keygen_deterministic,
    now_us,
    pack_ts,
    recv_frame,
    send_frame,
    sha3_256,
    unpack_ts,
    xor_bytes,
)


class AuthenticationServerBob:
    """
    Server Bob maintains:
      - Master secret key `priv_B` (256-bit, kept in memory / protected file)
      - In-memory verifier table `T`: ID_A -> (P_A, ek_A, d, z)
      - Replay cache of recently accepted (ID_A, ts_1) pairs within Delta_ts
    """

    def __init__(self, server_id: str, state_dir: Path, delta_ts_us: int = DEFAULT_DELTA_TS_US):
        self.server_id = server_id
        self.server_id_bytes = encode_id(server_id)
        self.state_dir = state_dir
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.delta_ts_us = delta_ts_us

        self.priv_key_path = self.state_dir / "server_privB.key"
        self.table_path = self.state_dir / "server_table_T.json"

        self.priv_b: bytes = self._load_or_create_priv_b()
        self.table_t: Dict[str, Dict[str, bytes]] = self._load_table_t()
        self._lock = threading.Lock()
        self._recent_ts: Dict[str, Dict[int, int]] = {}  # id -> {ts1: recv_time_us}

    def _load_or_create_priv_b(self) -> bytes:
        if self.priv_key_path.exists():
            key = self.priv_key_path.read_bytes()
            if len(key) == KEY_LEN:
                return key
        key = secrets.token_bytes(KEY_LEN)
        self.priv_key_path.write_bytes(key)
        os.chmod(self.priv_key_path, 0o600)
        return key

    def _load_table_t(self) -> Dict[str, Dict[str, bytes]]:
        if not self.table_path.exists():
            return {}
        raw = json.loads(self.table_path.read_text(encoding="utf-8"))
        table: Dict[str, Dict[str, bytes]] = {}
        for uid, entry in raw.items():
            table[uid] = {
                "P_A": bytes.fromhex(entry["P_A"]),
                "ek_A": bytes.fromhex(entry["ek_A"]),
                "d": bytes.fromhex(entry["d"]),
                "z": bytes.fromhex(entry["z"]),
            }
        return table

    def _save_table_t(self) -> None:
        serializable = {
            uid: {k: v.hex() for k, v in entry.items()}
            for uid, entry in self.table_t.items()
        }
        self.table_path.write_text(json.dumps(serializable, indent=2), encoding="utf-8")

    def _check_and_record_ts1(self, uid: str, ts1: int, ts_recv: int) -> bool:
        """Verify |ts_recv - ts1| <= Delta_ts and prevent replay within the window."""
        if abs(ts_recv - ts1) > self.delta_ts_us:
            return False
        with self._lock:
            user_cache = self._recent_ts.setdefault(uid, {})
            # Prune expired entries
            cutoff = ts_recv - self.delta_ts_us
            for old_ts in [t for t, r in user_cache.items() if r < cutoff]:
                del user_cache[old_ts]
            if ts1 in user_cache:
                return False
            user_cache[ts1] = ts_recv
        return True

    # ------------------------------------------------------------------
    # Phase 1: Registration (Step R4)
    # ------------------------------------------------------------------
    def handle_registration(self, payload: bytes) -> bytes:
        if len(payload) != ID_LEN + KEY_LEN:
            raise ValueError("Invalid registration request length.")
        id_bytes = payload[:ID_LEN]
        p_a = payload[ID_LEN : ID_LEN + KEY_LEN]
        uid = decode_id(id_bytes)

        d = secrets.token_bytes(KEY_LEN)
        z = secrets.token_bytes(KEY_LEN)
        d_a, z_a = derive_mlkem_seeds(id_bytes, p_a, self.priv_b, d, z)
        ek_a, _dk_a = mlkem_keygen_deterministic(d_a, z_a)
        assert len(ek_a) == MLKEM768_EK_LEN

        with self._lock:
            self.table_t[uid] = {"P_A": p_a, "ek_A": ek_a, "d": d, "z": z}
            self._save_table_t()

        print(f"[Phase 1 | REG] Registered user '{uid}' (ek_A={len(ek_a)} B, stored in Table T; dk_A discarded).")
        return ek_a

    # ------------------------------------------------------------------
    # Phase 2: Authentication (Steps A2 & A4)
    # ------------------------------------------------------------------
    def handle_client(self, conn: socket.socket, addr) -> None:
        try:
            msg_type, payload = recv_frame(conn)

            # ---- Phase 1: Registration ----
            if msg_type == MSG_REG_REQ:
                ek_a = self.handle_registration(payload)
                send_frame(conn, MSG_REG_RESP, ek_a)
                return

            # ---- Phase 2: Authentication (1-Way or 2-Way) ----
            if msg_type not in (MSG_AUTH_M1_1WAY, MSG_AUTH_M1_2WAY):
                send_frame(conn, MSG_ERROR, b"Unsupported message type.")
                return

            two_way = (msg_type == MSG_AUTH_M1_2WAY)
            t_start = time.perf_counter()

            # Expected M1 = ID_A (8) || ts1 (8) || C1 (1088) || C2 (32) || MAC1 (32) = 1,168 B
            expected_len = ID_LEN + TS_LEN + MLKEM768_CT_LEN + KEY_LEN + KEY_LEN
            if len(payload) != expected_len:
                send_frame(conn, MSG_ERROR, b"Invalid M1 length.")
                return

            offset = 0
            id_bytes = payload[offset : offset + ID_LEN]; offset += ID_LEN
            ts1_bytes = payload[offset : offset + TS_LEN]; offset += TS_LEN
            c1 = payload[offset : offset + MLKEM768_CT_LEN]; offset += MLKEM768_CT_LEN
            c2 = payload[offset : offset + KEY_LEN]; offset += KEY_LEN
            mac1 = payload[offset : offset + KEY_LEN]

            uid = decode_id(id_bytes)
            ts1 = unpack_ts(ts1_bytes)
            ts_recv = now_us()

            # Step A2.1: Timestamp freshness & replay check
            if not self._check_and_record_ts1(uid, ts1, ts_recv):
                send_frame(conn, MSG_ERROR, b"Timestamp expired or replayed.")
                return

            # Step A2.2: Lookup in-memory Table T, regenerate dk_A, decapsulate KS1'
            with self._lock:
                entry = self.table_t.get(uid)
            if entry is None:
                send_frame(conn, MSG_ERROR, b"Unknown user identity.")
                return

            p_a = entry["P_A"]
            d_a, z_a = derive_mlkem_seeds(id_bytes, p_a, self.priv_b, entry["d"], entry["z"])
            _ek_a, dk_a = mlkem_keygen_deterministic(d_a, z_a)
            ks1_prime = mlkem_decap(dk_a, c1)

            # Step A2.3: Unmask h1' = KS1' XOR C2
            h1_prime = xor_bytes(ks1_prime, c2)

            # Step A2.4: Iterative hashing up to 255 steps to match invariant anchor P_A
            cur = h1_prime
            u1_prime = None
            for step in range(1, HASH_CHAIN_LEN):
                cur = sha3_256(cur)
                if cur == p_a:
                    u1_prime = step
                    break

            if u1_prime is None:
                send_frame(conn, MSG_ERROR, b"Hash chain verification failed.")
                return

            # Step A2.5: Compute MAC2 and verify MAC1 == MAC2 (keep P_A and t=256 unchanged!)
            u1_bytes = struct.pack("!H", u1_prime)
            mac2 = hmac_sha3_256(ks1_prime, ts1_bytes + u1_bytes + c1 + c2)
            if not hmac.compare_digest(mac1, mac2):
                send_frame(conn, MSG_ERROR, b"MAC1 verification failed.")
                return

            if not two_way:
                t_server_ms = (time.perf_counter() - t_start) * 1000.0
                send_frame(conn, MSG_AUTH_OK_1WAY, b"AUTH_1WAY_OK")
                print(
                    f"[Phase 2 | 1-Way OK] user='{uid}' U1={u1_prime} "
                    f"server_crypto={t_server_ms:.4f} ms (anchor P_A unchanged)"
                )
                return

            # Step A2.6 (2-Way): Generate ts2, MAC3, and send M2 = {ts2, MAC3} (40 bytes)
            ts2 = now_us()
            ts2_bytes = pack_ts(ts2)
            mac3 = hmac_sha3_256(ks1_prime, ts2_bytes + ks1_prime)
            m2 = ts2_bytes + mac3  # 8 + 32 = 40 bytes
            t_pause = time.perf_counter()
            server_elapsed = t_pause - t_start
            send_frame(conn, MSG_AUTH_M2, m2)

            # Step A4 (Bob): Receive and verify E_AB (64 bytes)
            mtype_eab, e_ab = recv_frame(conn)
            t_resume = time.perf_counter()
            if mtype_eab != MSG_AUTH_EAB:
                send_frame(conn, MSG_ERROR, b"Expected E_AB message.")
                return

            pt_ab = ascon_decrypt(ks1_prime, e_ab, associated_data=b"E_AB", domain=b"E_AB")
            if pt_ab is None or len(pt_ab) < ID_LEN + TS_LEN:
                send_frame(conn, MSG_ERROR, b"Ascon decryption/verification of E_AB failed.")
                return

            recv_id_a = pt_ab[:ID_LEN]
            recv_ts2 = pt_ab[ID_LEN : ID_LEN + TS_LEN]
            if recv_id_a != id_bytes or recv_ts2 != ts2_bytes:
                send_frame(conn, MSG_ERROR, b"E_AB identity or timestamp mismatch.")
                return

            # Step A4 (Bob -> Alice): Send E_BA = Ascon(KS1', ID_B || ts1 || Data_BA) (64 bytes)
            data_ba = secrets.token_bytes(32)
            pt_ba = self.server_id_bytes + ts1_bytes + data_ba
            e_ba = ascon_encrypt(ks1_prime, pt_ba, associated_data=b"E_BA", domain=b"E_BA")
            server_elapsed += (time.perf_counter() - t_resume)
            send_frame(conn, MSG_AUTH_EBA, e_ba)

            print(
                f"[Phase 2 | 2-Way OK] user='{uid}' U1={u1_prime} "
                f"server_crypto={server_elapsed * 1000.0:.4f} ms "
                f"(M1={len(payload)}B, M2={len(m2)}B, E_AB={len(e_ab)}B, E_BA={len(e_ba)}B)"
            )

        except Exception as exc:
            try:
                send_frame(conn, MSG_ERROR, str(exc).encode("utf-8"))
            except Exception:
                pass
            print(f"[Server Error] {addr}: {exc}")
        finally:
            conn.close()

    def serve_forever(self, host: str, port: int) -> None:
        backends = get_backend_info()
        print(f"=== Authentication Server ({self.server_id}) ===")
        print(f"Backends : {backends}")
        print(f"State dir: {self.state_dir.resolve()} ({len(self.table_t)} registered users in RAM)")
        print(f"Listening: {host}:{port}")

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((host, port))
            srv.listen(64)
            while True:
                conn, addr = srv.accept()
                threading.Thread(
                    target=self.handle_client, args=(conn, addr), daemon=True
                ).start()


def main() -> None:
    parser = argparse.ArgumentParser(description="Post-Quantum 2FA Authentication Server (Bob)")
    parser.add_argument("--host", default="127.0.0.1", help="Bind IP address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=9000, help="TCP port (default: 9000)")
    parser.add_argument("--server-id", default="ServerB", help="Server identity (<= 8 bytes)")
    parser.add_argument("--state-dir", default="./server_state", help="Directory for priv_B and Table T")
    parser.add_argument("--delta-ts-ms", type=int, default=5000, help="Timestamp freshness window in ms")
    args = parser.parse_args()

    server = AuthenticationServerBob(
        server_id=args.server_id,
        state_dir=Path(args.state_dir),
        delta_ts_us=args.delta_ts_ms * 1000,
    )
    server.serve_forever(args.host, args.port)


if __name__ == "__main__":
    main()
