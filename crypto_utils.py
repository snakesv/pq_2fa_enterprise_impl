"""
Cryptographic primitives for the Post-Quantum Two-Factor Authentication Scheme
(ML-KEM-768, Ascon-128a AEAD, SHA3-256, Lamport Hash Chain, PBKDF2, HMAC-SHA3-256).

Backends supported:
  - ML-KEM-768:
      1) liboqs-python (`oqs`)  [Recommended C/AVX2 backend used in paper benchmarks]
      2) kyber-py (`kyber_py`)  [Pure-Python NIST FIPS 203 backend with native _keygen_internal(d, z)]
  - Ascon-128a AEAD:
      1) pyascon (`ascon`)      [Recommended NIST SP 800-232 backend used in paper benchmarks]
  - SHA3-256, PBKDF2-HMAC-SHA3-256, HMAC-SHA3-256:
      Python `hashlib` / `hmac` backed by OpenSSL 3.2.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
import time
from typing import Tuple

# Protocol constants (exact match with Table 1 and Section 3 of the paper)
HASH_CHAIN_LEN = 256          # Fixed anchor depth t = 256
PBKDF2_ITERS = 100_000        # c = 100,000 iterations
KEY_LEN = 32                  # 256-bit keys / digests
ID_LEN = 8                    # 8-byte fixed-width entity identifier
TS_LEN = 8                    # 8-byte big-endian int64 timestamp (microseconds)
DATA_PAYLOAD_LEN = 32         # 32-byte confirmation payload (Data_AB, Data_BA)
ASCON_TAG_LEN = 16            # 128-bit Ascon authentication tag
MLKEM768_EK_LEN = 1184        # NIST FIPS 203 ML-KEM-768 encapsulation key size
MLKEM768_CT_LEN = 1088        # NIST FIPS 203 ML-KEM-768 ciphertext size
DEFAULT_DELTA_TS_US = 5_000_000  # 5 seconds freshness window (microseconds)

# ---------------------------------------------------------------------------
# Optional cryptographic library imports
# ---------------------------------------------------------------------------
_KEM_BACKEND = None
try:
    import oqs  # type: ignore
    _KEM_BACKEND = "liboqs"
except ImportError:
    try:
        from kyber_py.ml_kem import ML_KEM_768  # type: ignore
        _KEM_BACKEND = "kyber_py"
    except ImportError:
        _KEM_BACKEND = None

try:
    import ascon  # type: ignore
    _ASCON_BACKEND = "pyascon"
except ImportError:
    _ASCON_BACKEND = None


def get_backend_info() -> dict:
    """Return active cryptographic library backends."""
    return {
        "ml_kem_768": _KEM_BACKEND or "MISSING (install liboqs-python or kyber-py)",
        "ascon_128a": _ASCON_BACKEND or "MISSING (install ascon / pyascon)",
        "hash_kdf_mac": "hashlib/hmac (OpenSSL)",
    }


# ---------------------------------------------------------------------------
# Basic helpers: ID encoding, timestamps, XOR, SHA3-256, PBKDF2, HMAC
# ---------------------------------------------------------------------------
def encode_id(entity_id: str) -> bytes:
    """Encode an entity ID into exactly 8 bytes (UTF-8, right-padded with NUL)."""
    raw = entity_id.encode("utf-8")
    if len(raw) > ID_LEN:
        raise ValueError(f"Entity ID '{entity_id}' exceeds {ID_LEN} bytes.")
    return raw.ljust(ID_LEN, b"\x00")


def decode_id(raw_id: bytes) -> str:
    """Decode an 8-byte fixed-width entity ID."""
    return raw_id.rstrip(b"\x00").decode("utf-8")


def now_us() -> int:
    """Current UNIX timestamp in microseconds (int64)."""
    return time.time_ns() // 1_000


def pack_ts(ts_us: int) -> bytes:
    return struct.pack("!Q", ts_us)


def unpack_ts(raw: bytes) -> int:
    return struct.unpack("!Q", raw)[0]


def xor_bytes(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError(f"XOR length mismatch: {len(a)} vs {len(b)}")
    return bytes(x ^ y for x, y in zip(a, b))


def sha3_256(data: bytes) -> bytes:
    """H(x) = SHA3-256(x)."""
    return hashlib.sha3_256(data).digest()


def hash_chain(x: bytes, steps: int) -> bytes:
    """Compute H^steps(x) iteratively."""
    if steps < 0:
        raise ValueError("Hash chain steps must be non-negative.")
    cur = x
    for _ in range(steps):
        cur = hashlib.sha3_256(cur).digest()
    return cur


def derive_root_key_hA(id_bytes: bytes, password: str, salt: bytes, iterations: int = PBKDF2_ITERS) -> bytes:
    """
    Step R2 / A1:
      CR_A = ID_A || PW_A
      h_A  = PBKDF2(HMAC-SHA3-256, CR_A, Salt, 100000, 256 bits)
    """
    cr_a = id_bytes + password.encode("utf-8")
    return hashlib.pbkdf2_hmac("sha3_256", cr_a, salt, iterations, dklen=KEY_LEN)


def derive_local_key_KSA(id_bytes: bytes, password: str, pin: str) -> bytes:
    """
    Step R5 / A1:
      KS_A = H(CR_A || PIN_A)
    """
    cr_a = id_bytes + password.encode("utf-8")
    return sha3_256(cr_a + pin.encode("utf-8"))


def hmac_sha3_256(key: bytes, message: bytes) -> bytes:
    """HMAC[key, message] using HMAC-SHA3-256."""
    return hmac.new(key, message, hashlib.sha3_256).digest()


def validate_password_pin_policy(password: str, pin: str) -> None:
    """
    Enforce Section 3.1 policy:
      - Password L >= 12 printable ASCII characters (0x21..0x7E)
      - PIN: exactly 6 digits
    """
    if len(password) < 12 or not all(33 <= ord(c) <= 126 for c in password):
        raise ValueError("Password must be at least 12 printable ASCII characters (no spaces).")
    if len(pin) != 6 or not pin.isdigit():
        raise ValueError("PIN must be exactly 6 numeric digits.")


# ---------------------------------------------------------------------------
# Ascon-128a AEAD (NIST SP 800-232)
# ---------------------------------------------------------------------------
def _ascon_key_nonce(key_256: bytes, domain: bytes) -> Tuple[bytes, bytes]:
    """
    Derive a 16-byte Ascon-128a key and a 16-byte domain-separated nonce
    from a 256-bit protocol key (KS_A or KS_1).
    Because KS_A is unique per user registration and KS_1 is freshly
    encapsulated per session, domain-separated nonces are never reused
    under the same key and require zero extra nonce bytes on the wire.
    """
    k_128 = key_256[:16]
    nonce_128 = sha3_256(key_256 + b"|ASCON_NONCE|" + domain)[:16]
    return k_128, nonce_128


def ascon_encrypt(key_256: bytes, plaintext: bytes, associated_data: bytes = b"", domain: bytes = b"DEFAULT") -> bytes:
    """Ascon-128a authenticated encryption returning (ciphertext || 16-byte tag)."""
    if _ASCON_BACKEND != "pyascon":
        raise RuntimeError(
            "pyascon (`ascon`) is not installed. Run: pip install ascon"
        )
    k_128, nonce_128 = _ascon_key_nonce(key_256, domain)
    return ascon.encrypt(k_128, nonce_128, associated_data, plaintext, variant="Ascon-128a")


def ascon_decrypt(key_256: bytes, ciphertext_and_tag: bytes, associated_data: bytes = b"", domain: bytes = b"DEFAULT") -> bytes | None:
    """Ascon-128a authenticated decryption returning plaintext or None on tag failure."""
    if _ASCON_BACKEND != "pyascon":
        raise RuntimeError(
            "pyascon (`ascon`) is not installed. Run: pip install ascon"
        )
    k_128, nonce_128 = _ascon_key_nonce(key_256, domain)
    return ascon.decrypt(k_128, nonce_128, associated_data, ciphertext_and_tag, variant="Ascon-128a")


# ---------------------------------------------------------------------------
# ML-KEM-768 (NIST FIPS 203)
# ---------------------------------------------------------------------------
def derive_mlkem_seeds(id_bytes: bytes, p_a: bytes, priv_b: bytes, d: bytes, z: bytes) -> Tuple[bytes, bytes]:
    """
    Equations (8)-(9):
      d_A = H(ID_A || P_A || priv_B || d)
      z_A = H(ID_A || P_A || priv_B || z)
    """
    d_a = sha3_256(id_bytes + p_a + priv_b + d)
    z_a = sha3_256(id_bytes + p_a + priv_b + z)
    return d_a, z_a


def mlkem_keygen_deterministic(d_a: bytes, z_a: bytes) -> Tuple[bytes, bytes]:
    """
    ML-KEM-768 deterministic key generation: GENKEY(d_A, z_A) -> (ek_A, dk_A).

    - With `kyber-py`: calls NIST FIPS 203 `ML_KEM_768._keygen_internal(d_a, z_a)` directly.
    - With `liboqs`: uses `generate_keypair_seed(d_a + z_a)` if supported by the
      installed liboqs build; otherwise uses `kyber-py` for exact deterministic
      regeneration while keeping `liboqs` for fast ENCAP/DECAP.
    """
    if _KEM_BACKEND == "liboqs":
        with oqs.KeyEncapsulation("ML-KEM-768") as kem:
            if hasattr(kem, "generate_keypair_seed"):
                ek = kem.generate_keypair_seed(d_a + z_a)
                dk = kem.export_secret_key()
                return bytes(ek), bytes(dk)
        # Fallback to kyber-py for deterministic FIPS 203 seed keygen if liboqs build lacks seed API
        try:
            from kyber_py.ml_kem import ML_KEM_768 as _KYBER  # type: ignore
            ek, dk = _KYBER._keygen_internal(d_a, z_a)
            return bytes(ek), bytes(dk)
        except ImportError as exc:
            raise RuntimeError(
                "Installed liboqs build does not expose generate_keypair_seed(). "
                "Install `kyber-py` alongside `liboqs-python` (pip install kyber-py) "
                "to enable deterministic FIPS 203 ML-KEM-768._keygen_internal(d_A, z_A)."
            ) from exc

    if _KEM_BACKEND == "kyber_py":
        ek, dk = ML_KEM_768._keygen_internal(d_a, z_a)
        return bytes(ek), bytes(dk)

    raise RuntimeError(
        "No ML-KEM-768 backend found. Install `liboqs-python` and/or `kyber-py`."
    )


def mlkem_encap(ek_a: bytes) -> Tuple[bytes, bytes]:
    """ML-KEM-768 encapsulation: ENCAP(ek_A) -> (C_1 [1088 B], KS_1 [32 B])."""
    if _KEM_BACKEND == "liboqs":
        with oqs.KeyEncapsulation("ML-KEM-768") as kem:
            ct, ss = kem.encap_secret(ek_a)
            return bytes(ct), bytes(ss)
    if _KEM_BACKEND == "kyber_py":
        ss, ct = ML_KEM_768.encaps(ek_a)
        return bytes(ct), bytes(ss)
    raise RuntimeError("No ML-KEM-768 backend found.")


def mlkem_decap(dk_a: bytes, c1: bytes) -> bytes:
    """ML-KEM-768 decapsulation: DECAP(dk_A, C_1) -> KS_1 [32 B]."""
    if _KEM_BACKEND == "liboqs":
        with oqs.KeyEncapsulation("ML-KEM-768", secret_key=dk_a) as kem:
            ss = kem.decap_secret(c1)
            return bytes(ss)
    if _KEM_BACKEND == "kyber_py":
        ss = ML_KEM_768.decaps(dk_a, c1)
        return bytes(ss)
    raise RuntimeError("No ML-KEM-768 backend found.")


# ---------------------------------------------------------------------------
# Framing helpers for TCP socket messages
# ---------------------------------------------------------------------------
def send_frame(sock, msg_type: int, payload: bytes) -> None:
    """Send a length-prefixed binary frame: [1B type][4B length][payload]."""
    header = struct.pack("!BI", msg_type, len(payload))
    sock.sendall(header + payload)


def recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Socket closed prematurely.")
        buf.extend(chunk)
    return bytes(buf)


def recv_frame(sock) -> Tuple[int, bytes]:
    header = recv_exact(sock, 5)
    msg_type, length = struct.unpack("!BI", header)
    payload = recv_exact(sock, length) if length > 0 else b""
    return msg_type, payload


# Message type tags for TCP framing
MSG_REG_REQ = 0x01      # Phase 1: Alice -> Bob {ID_A, P_A}
MSG_REG_RESP = 0x02     # Phase 1: Bob -> Alice {ek_A}
MSG_AUTH_M1_2WAY = 0x11 # Phase 2 (2-Way): Alice -> Bob M1 (1,168 bytes)
MSG_AUTH_M1_1WAY = 0x10 # Phase 2 (1-Way): Alice -> Bob M1 (1,168 bytes)
MSG_AUTH_M2 = 0x12      # Phase 2 (2-Way): Bob -> Alice M2 (40 bytes)
MSG_AUTH_EAB = 0x13     # Phase 2 (2-Way): Alice -> Bob E_AB (64 bytes)
MSG_AUTH_EBA = 0x14     # Phase 2 (2-Way): Bob -> Alice E_BA (64 bytes)
MSG_AUTH_OK_1WAY = 0x15 # Phase 2 (1-Way): Bob -> Alice status
MSG_ERROR = 0xFF        # Error notification
