# Next-Gen eXchange Protocol (NXP)

<p align="center">
  <strong>A research transport protocol over UDP combining a hybrid post-quantum handshake, multiplexed streams, deadline-bounded messages, and formal verification.</strong>
</p>

<p align="center">
  <a href="https://github.com/aajli-Abdallah/Next-Gen-eXchange-Protocol/releases/tag/v1.0.0"><img src="https://img.shields.io/badge/Release-v1.0.0-2563eb.svg" alt="Release v1.0.0"></a>
  <img src="https://img.shields.io/badge/Platform-Python%203.10%2B%20(tested%203.13)-3776ab.svg" alt="Platform Python 3.10+">
  <img src="https://img.shields.io/badge/Crypto-ML--KEM--768%20%2B%20X25519%20%7C%20ML--DSA--65%20%2B%20Ed25519-0d9488.svg" alt="Hybrid Post-Quantum Cryptography">
  <img src="https://img.shields.io/badge/Formal-Tamarin%201.12.0-7c3aed.svg" alt="Tamarin 1.12.0">
  <img src="https://img.shields.io/badge/Privacy-100%25%20Offline%20%7C%20Zero%20Telemetry-16a34a.svg" alt="100% Offline | Zero Telemetry">
  <img src="https://img.shields.io/badge/License-Copyright%20%C2%A9%202026%20AAJLI%20Abdallah-111827.svg" alt="Copyright © 2026 AAJLI Abdallah">
</p>

**Next-Gen eXchange Protocol (NXP)** is a clean, readable, sans-I/O research transport protocol built over UDP. It explores how a modern QUIC-inspired transport behaves when equipped with **hybrid post-quantum key exchange and signatures** (requiring both classical and post-quantum primitives to hold), **deadline-bounded unreliable-after-TTL messages** alongside reliable ordered streams, **strict 3x anti-amplification**, and a **machine-checked symbolic security proof** in Tamarin.

> **Research Disclaimer:** NXP v1.0.0 is experimental, unaudited research code. Do **not** use it to protect real or sensitive production data.

---

## 📖 Table of Contents

- [💡 Highlights & Principles](#-highlights--principles)
- [🎯 Key Features](#-key-features)
- [🚀 Quick Start & Testing](#-quick-start--testing)
- [🎨 Design & User Experience](#-design--user-experience)
- [🔒 Privacy & Offline First](#-privacy--offline-first)
- [🏗️ Technical Architecture](#-technical-architecture)
- [📚 Documentation & Blueprint](#-documentation--blueprint)
- [📦 Changelog & Releases](#-changelog--releases)
- [🗺️ Roadmap](#️-roadmap)
- [👤 Author](#-author)

---

## 💡 Highlights & Principles

- **Hybrid Post-Quantum Security:** Both classical and post-quantum algorithms must verify and remain unbroken—`ML-KEM-768 + X25519` for key exchange and `ML-DSA-65 + Ed25519` for server authentication.
- **Sans-I/O Core:** The protocol engine (`Connection`, `Client`, `Server`) takes `(datagram, addr, now)` in and emits `(datagram, addr)` out, keeping it cleanly decoupled from sockets so the exact same code runs on real UDP (`demo.py`) and in the deterministic virtual-clock simulator (`nxp/sim.py`).
- **Formally Modeled Handshake:** Core handshake security properties—executability, server authentication, hybrid secrecy with forward secrecy, and the expected absence of client authentication—are checked in Tamarin (`formal/nxp_handshake.spthy`).
- **Reproducible Evaluation:** Benchmarks and ablations compare NXP directly against `aioquic` (Reno) over the same virtual-clock network simulator, with raw CSV outputs committed under `results/`.
- **Minimal Dependencies:** Core protocol and tests require only `cryptography>=51`. `aioquic==1.10.0` is used strictly for the comparison experiments.

---

## 🎯 Key Features

### 🔐 Hybrid Handshake & Packet Protection
- 1-RTT authenticated handshake (2-RTT with stateless cookie retry enabled).
- Padded `ClientHello` (`CH_PADDED = 2370 B`) and strict 3x anti-amplification budget on server handshake resends.
- Stateless rotating 30-second HMAC retry cookies (`require_cookie=True`) to prevent spoofing and state exhaustion before public-key work.
- Per-direction `AES-256-GCM` payload encryption with `AES-ECB` packet-number header protection and strict replay/duplicate window rejection.

### 📡 Streams & Deadline Messages
- Up to 64 multiplexed reliable ordered byte streams (`MAX_STREAMS = 64`) with per-stream sliding-window flow control (`256 KiB`).
- Deadline-bounded messages (`send_message(data, now, ttl)`) that are retransmitted until `now + ttl` and silently dropped once stale—avoiding head-of-line delay for telemetry and real-time payloads.
- Compact binary frame encoding for `PING`, `ACK`, `STREAM`, `MSG`, `MAX_DATA`, `PATH_CHALLENGE`, `PATH_RESPONSE`, and `CLOSE`.

### ⚡ Recovery, Congestion Control & Mobility
- RFC 9002–style loss detection (3-packet threshold and RTT-based time threshold) with PTO probing.
- NewReno congestion control with pacing and an every-2nd-packet / 10 ms ACK policy (`ACK_EVERY = 2`, `ACK_DELAY = 0.010`).
- Validated connection migration using `PATH_CHALLENGE` / `PATH_RESPONSE` probes before switching peer addresses.

### 🧪 Simulation, Testing & Formal Proofs
- Deterministic virtual-clock simulator with configurable RTT, loss, jitter, duplication, bandwidth bottleneck, drop-tail queue, and packet tampering.
- 12 protocol and attack tests in `tests/test_nxp.py` covering handshakes, cookies, loss/reordering, flow control, wrong identity, amplification limits, tampering, replay/forgery, migration, message expiry, max message size, and garbage-parser fuzzing.
- Real loopback UDP demo (`demo.py`) transferring 4 MiB with SHA-256 integrity verification and a deadline telemetry message.
- Side-by-side comparison harness against `aioquic` (`experiments/run.py` and `experiments/quic_baseline.py`).

---

## 🚀 Quick Start & Testing

Calling the virtual environment's interpreter directly avoids activation issues and leaves system Python untouched.

> **Upstream test note:** v1.0.0 was verified on **Linux only** (Python 3.13.14, `cryptography 51.0.1`), where all 12 tests passed and `demo.py` transferred 4 MiB with a matching SHA-256. Windows and macOS have not yet been tested upstream.

### Linux / macOS
```bash
python3 -m venv .venv
.venv/bin/python -m pip install "cryptography>=51"
.venv/bin/python -m unittest -v tests.test_nxp
.venv/bin/python demo.py
```

### Windows (PowerShell)
```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python -m pip install "cryptography>=51"
.\.venv\Scripts\python -m unittest -v tests.test_nxp
.\.venv\Scripts\python demo.py
```

### Experiments & Benchmarks (optional)
`requirements.txt` also installs `aioquic==1.10.0`, which is only needed for the comparison experiments:

```bash
# Linux / macOS (on Windows, use .\.venv\Scripts\python)
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python bench.py
.venv/bin/python -m experiments.run bulk20    # also: bulk100, messages, handshake
```

### Formal Verification (optional)
```bash
tamarin-prover formal/nxp_handshake.spthy --prove   # Tamarin 1.12.0 + Maude
```

For Debian/Ubuntu `python3.13-venv` notes, avoiding `--break-system-packages`, and `cryptography` wheel troubleshooting, see [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md).

---

## 🎨 Design & User Experience

- **Readable Reference Code:** The entire transport implementation fits in ~800 lines of clean, well-factored Python across five modules under `nxp/`.
- **Zero-Friction CLI Output:** Every entry point (`tests.test_nxp`, `demo.py`, `bench.py`, `experiments.run`) produces clear, concise terminal summaries and machine-readable CSV outputs.
- **Reproducible Virtual Time:** Tests and experiments run deterministically with fixed random seeds, eliminating flakiness from OS timers or live networks.
- **Clean Wire Framing:** Explicit big-endian `struct` formats make packet headers and frames easy to inspect, debug, and reason about.

---

## 🔒 Privacy & Offline First

- **100% Offline Execution:** All tests, benchmarks, and formal checks run strictly locally. `demo.py` binds exclusively to loopback (`127.0.0.1`).
- **Zero Telemetry & Zero Tracking:** No analytics, no external callbacks, no background services, and no data collection of any kind.
- **Local Artifacts:** All experimental outputs are written locally as plain CSV files in `results/`.
- **Research-Only Cryptography Warning:** Despite using modern hybrid primitives, NXP v1.0.0 has **not** undergone an independent cryptographic or implementation audit and must not be used for sensitive real-world traffic.

---

## 🏗️ Technical Architecture

| Component | Path | Responsibility |
| --- | --- | --- |
| Wire formats | `nxp/wire.py` | Big-endian packet/frame codecs, fragmentation, and `Reassembler` (`MAX_DGRAM = 1200`, `MAX_HS_MSG = 8192`). |
| Cryptography | `nxp/crypto.py` | Hybrid identity (`Ed25519` + `ML-DSA-65`), hybrid KEM (`ML-KEM-768` + `X25519`), `HKDF-SHA256`, `AES-256-GCM`, header protection. |
| Connection engine | `nxp/connection.py` | Sans-I/O `Connection` & `Stream`: framing, flow control, replay protection, deadline messages, loss recovery, NewReno, pacing, path migration. |
| Handshake & mux | `nxp/endpoint.py` | `Client` & `Server` state machines, key schedule, stateless cookie retry, 3x anti-amplification, CID demultiplexing. |
| Simulator | `nxp/sim.py` | Deterministic virtual-clock network (`Net`) with RTT, loss, jitter, duplication, bandwidth limit, and packet tampering hooks. |
| Formal model | `formal/nxp_handshake.spthy` | Tamarin 1.12.0 symbolic Dolev-Yao model of the handshake. |
| Experiments | `experiments/` | Reproducible virtual-clock harness (`run.py`) and `aioquic` baseline adapter (`quic_baseline.py`). |
| Results | `results/` | Raw CSV outputs (`bulk_20ms.csv`, `bulk_100ms.csv`, `handshake.csv`, `messages.csv`) and `tamarin_summary.txt`. |

- **Language:** Python 3.10+ (verified on Python 3.13.14)
- **Core Dependency:** `cryptography>=51`
- **Experiments Dependency:** `aioquic==1.10.0`
- **Architecture:** Sans-I/O event-driven protocol core + deterministic simulator + optional `asyncio` UDP driver

---

## 📚 Documentation & Blueprint

- [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) — Step-by-step environment setup, Linux/macOS & Windows PowerShell commands, `aioquic` setup, and troubleshooting.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Step-by-step walkthrough of the protocol modules, wire formats, streams, deadline messages, loss recovery, NewReno, and path migration.
- [docs/CRYPTO_AND_FORMAL_MODEL.md](docs/CRYPTO_AND_FORMAL_MODEL.md) — Hybrid PQ handshake flow, key schedule, packet protection, anti-amplification, and Tamarin proof summary.
- [docs/TESTING_AND_EXPERIMENTS.md](docs/TESTING_AND_EXPERIMENTS.md) — Guide to the 12 protocol/attack tests, `demo.py`, `bench.py`, experiment scripts, and recorded CSV results.
- [docs/ROADMAP.md](docs/ROADMAP.md) — Completed v1.0.0 milestones and planned future improvements (including known v1.0.0 edge cases).

---

## 📦 Changelog & Releases

See [CHANGELOG.md](CHANGELOG.md) for the full release history.

- **Latest Release:** [v1.0.0 — 2026-12-23](https://github.com/aajli-Abdallah/Next-Gen-eXchange-Protocol/releases/tag/v1.0.0)

---

## 🗺️ Roadmap

- [x] Hybrid post-quantum handshake (`ML-KEM-768 + X25519` and `ML-DSA-65 + Ed25519`)
- [x] Stateless 30 s cookie retry and 3x anti-amplification budget on resends
- [x] Multiplexed reliable streams with sliding-window flow control (`256 KiB` / stream)
- [x] Deadline-bounded messages (`send_message` with TTL expiry)
- [x] Loss recovery, NewReno congestion control, pacing, and every-2nd-packet ACKs
- [x] Validated path migration (`PATH_CHALLENGE` / `PATH_RESPONSE`)
- [x] Deterministic virtual-clock simulator, 12 unit/attack tests, and real loopback UDP demo
- [x] Reproducible `aioquic` comparison experiments and raw CSV datasets
- [x] Tamarin 1.12.0 symbolic verification of handshake properties
- [ ] Harden `RETRY` handling so stale or spoofed cookies do not permanently stall the handshake
- [ ] Enforce stream finality (`FIN`) against conflicting or out-of-range frames
- [ ] Reset `ssthresh`, `srtt`, `rttvar`, and `pacing_at` upon validated path migration
- [ ] Prevent large queued messages from head-of-line blocking smaller messages behind `control` frames
- [ ] Add optional mutual (client) authentication and verify it in Tamarin
- [ ] Validate setup, tests, and loopback demo on Windows and macOS
- [ ] Improve handshake loss recovery under high packet loss (20%+)

---

## 👤 Author

**AAJLI Abdallah**  
- 📧 Email: [ingenieur.aajli@gmail.com](mailto:ingenieur.aajli@gmail.com)  
- 🐙 GitHub: [@aajli-Abdallah](https://github.com/aajli-Abdallah)  
- 🌐 Website: [aajli.com](https://aajli.com)  

© 2026 AAJLI Abdallah. All rights reserved.
