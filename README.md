# Post-Quantum Two-Factor Mutual Authentication Scheme (ML-KEM-768 + Ascon AEAD + Hash Chains)

Reference client–server software prototype implementing the post-quantum two-factor mutual authentication protocol proposed in:

> *"A Post-Quantum Two-Factor User Authentication Scheme Based on ML-KEM, Ascon AEAD, and Hash Chains for Enterprise Networks"*

---

## 1. Architecture & File Overview

The repository contains two standalone network applications (**Client Alice** in the LAN and **Authentication Server Bob** in the DMZ), a shared cryptographic module, and a hardware benchmarking script:

| File | Role |
| :--- | :--- |
| `server.py` | **Authentication Server (Bob)** — handles Phase 1 user registration, in-memory verifier table $T$, deterministic ML-KEM-768 key regeneration, invariant-anchor ($P_A, t=256$) hash-chain verification, timestamp replay protection, and Phase 2 (1-Way & 2-Way) authentication. |
| `client.py` | **Client Workstation (Alice)** — emulates the hardware USB Token (`usb_token.bin`, 1,240 bytes) and offline backup key (`backup_hA.key`), enforces the password/PIN policy ($L \ge 12$ ASCII chars + 6-digit PIN), performs local Ascon-128a token unlocking and 100,000-round PBKDF2, and executes Phase 1 & Phase 2 over TCP. |
| `crypto_utils.py` | Shared implementation of NIST FIPS 203 **ML-KEM-768**, NIST SP 800-232 **Ascon-128a AEAD**, **SHA3-256**, **Lamport Hash Chains** ($t=256$), **PBKDF2-HMAC-SHA3-256** ($c=100{,}000$), **HMAC-SHA3-256**, and binary TCP framing. |
| `benchmark.py` | Micro-benchmarking suite that measures average execution times over 10,000 iterations for every cryptographic primitive and computes Phase 2 client, server, and total online authentication latency. |
| `requirements.txt` | Python package dependencies. |

---

## 2. Protocol Byte-Size Specification

The wire and storage formats strictly follow Section 3 and Section 4.2 of the paper:

* **USB Token Storage (`usb_token.bin`):** `1,240 bytes`
  * `ID_A` (8 B) + `Ascon-128a(KS_A, Salt [32 B] || ek_A [1,184 B])` (1,216 B ciphertext + 16 B tag)
* **Phase 2 — One-Way Mode Bandwidth:** `1,168 bytes`
  * `M1 = {ID_A (8 B), ts_1 (8 B), C_1 (1,088 B), C_2 (32 B), MAC_1 (32 B)}`
* **Phase 2 — Two-Way Mutual Authentication Bandwidth:** `1,336 bytes`
  * `M1` (`1,168 B`) + `M2 = {ts_2 (8 B), MAC_3 (32 B)}` (`40 B`) + `E_AB` (`64 B`) + `E_BA` (`64 B`)

---

## 3. Prerequisites & Installation (Ubuntu 22.04 LTS)

### 3.1 System Requirements
* **OS:** Ubuntu 22.04 LTS (or any modern Linux / macOS / WSL2 environment)
* **Python:** Python 3.10+
* **OpenSSL:** OpenSSL 3.x (provides hardware-accelerated SHA3-256 / PBKDF2 / HMAC)

### 3.2 Quick Installation (Pure-Python FIPS 203 + Ascon)
For immediate functional testing without compiling C libraries:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### 3.3 High-Performance Installation with `liboqs` (AVX2 — Recommended for Paper Benchmarks)
To reproduce the sub-millisecond AVX2 timings reported in Table 5 and Table 6 of the paper, build and install the Open Quantum Safe `liboqs` C library and `liboqs-python`:

```bash
# 1. Install build tools
sudo apt update && sudo apt install -y cmake gcc ninja-build libssl-dev git

# 2. Build and install liboqs (C library with AVX2 optimizations)
git clone --depth=1 https://github.com/open-quantum-safe/liboqs.git
cmake -S liboqs -B liboqs/build -GNinja -DBUILD_SHARED_LIBS=ON -DCMAKE_INSTALL_PREFIX=/usr/local
cmake --build liboqs/build --parallel
sudo cmake --install liboqs/build
sudo ldconfig

# 3. Install liboqs-python inside your virtual environment
source .venv/bin/activate
pip install liboqs-python
```

`crypto_utils.py` automatically detects `liboqs-python` when available and falls back to `kyber-py` if `liboqs` is not installed.

---

## 4. Running the Client and Server Programs

You can run both programs on the same machine (`127.0.0.1`) or across two separate hosts in a LAN/DMZ testbed.

### Step 1: Start the Authentication Server (Bob)
On the server machine (or Terminal 1):

```bash
python3 server.py --host 0.0.0.0 --port 9000 --server-id ServerB --state-dir ./server_state
```

* Bob generates a 256-bit master secret key `server_privB.key` (permissions `0600`) and loads the verifier table `server_table_T.json` into RAM.
* **Note:** Bob never stores user decapsulation keys `dk_A` on disk; they are regenerated deterministically on demand from `(priv_B, d, z)`.

### Step 2: Execute Phase 1 — User Registration (Alice)
On the client workstation (or Terminal 2):

```bash
python3 client.py register \
    --host 127.0.0.1 --port 9000 \
    --user Alice \
    --password "Str0ng!Pass#2026" \
    --pin 482916 \
    --token ./client_state/usb_token.bin \
    --backup ./client_state/backup_hA.key
```

Expected output:
```text
[Phase 1 | REG OK] User 'Alice' registered in 58.42 ms.
  USB Token saved : ./client_state/usb_token.bin (1240 bytes: 8B ID + 32B Salt + 1184B ek_A + 16B Tag)
  Backup h_A saved: ./client_state/backup_hA.key (32 bytes)
```

### Step 3: Execute Phase 2 — Two-Way Mutual Authentication (Alice <-> Bob)
```bash
python3 client.py auth \
    --host 127.0.0.1 --port 9000 \
    --mode 2way \
    --user Alice \
    --password "Str0ng!Pass#2026" \
    --pin 482916 \
    --token ./client_state/usb_token.bin
```

Expected output:
```text
[Phase 2 | 2-Way Mutual Auth OK] User='Alice' <-> Server='ServerB' | t1=143, U1=113
  Local PBKDF2 (100k rounds) : 51.20 ms
  Client online crypto time  : 0.5354 ms
  Total Phase 2 bandwidth    : 1336 bytes (M1=1168B, M2=40B, E_AB=64B, E_BA=64B)
  Shared Session Key KS1     : 9f3c2a...
```

### Step 4: Execute Phase 2 — One-Way Authentication Mode
For low-latency one-way access control (omitting Steps A3 and A4):

```bash
python3 client.py auth \
    --host 127.0.0.1 --port 9000 \
    --mode 1way \
    --user Alice \
    --password "Str0ng!Pass#2026" \
    --pin 482916 \
    --token ./client_state/usb_token.bin
```

### Step 5: Emergency Key Recovery Mode (Using Offline Backup `h_A`)
If the user authenticates with the offline backup root key file:

```bash
python3 client.py auth \
    --host 127.0.0.1 --port 9000 \
    --mode 2way \
    --user Alice \
    --password "Str0ng!Pass#2026" \
    --pin 482916 \
    --token ./client_state/usb_token.bin \
    --recovery-key ./client_state/backup_hA.key
```

---

## 5. Verifying Security Defenses Locally

1. **Wrong Password / Wrong PIN (Local Abort):** Run `client.py auth` with `--pin 000000`. Ascon-128a decryption of `C_A` fails immediately and the client aborts **without sending any packet to Bob**.
2. **Desynchronization Resistance:** Run `client.py auth` repeatedly (e.g., 10 times in a row). Every session succeeds with a fresh random `t1` and `KS1` while Bob's stored anchor `P_A` and `t = 256` remain completely unchanged.

---

## 6. Performance Benchmarking Guide

### 6.1 Primitive & Phase 2 Micro-Benchmarks (Tables 5 & 6)
Run `benchmark.py` independently on the **Client workstation** (e.g., Intel Core i7-8750H) and the **Authentication Server** (e.g., Intel Core i7-12700K):

```bash
python3 benchmark.py --runs 10000 --kdf-runs 50
```

This prints:
* Average execution times (in `ms`) over 10,000 runs for $T_H$ (`SHA3-256`), $T_{\text{MAC}}$ (`HMAC-SHA3-256`), $T_{\text{Ascon}}$ (`Ascon-128a`), $T_{\text{KDF}}$ (`PBKDF2`, $c=100{,}000$), $T_{\text{GK}}$, $T_{\text{ENC}}$, and $T_{\text{DEC}}$ (`ML-KEM-768`).
* Computed Phase 2 online execution times for both **2-Way** and **1-Way** modes at average hash chain depth $\bar{t}_1 = \bar{U}_1 = 128$.

### 6.2 End-to-End Network Latency Measurement
To measure live TCP authentication latency over your LAN/DMZ network across 100 consecutive sessions:

```bash
for i in $(seq 1 100); do
  python3 client.py auth --host <SERVER_IP> --port 9000 --mode 2way \
    --user Alice --password "Str0ng!Pass#2026" --pin 482916 \
    --token ./client_state/usb_token.bin | grep "Client online"
done
```

For reproducible hardware benchmarks, disable CPU frequency scaling (`performance` governor on Linux) and ensure no background heavy workloads are active during measurement:

```bash
sudo cpupower frequency-set -g performance
```
