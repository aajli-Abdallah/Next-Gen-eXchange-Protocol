# Testing, Benchmarks & Experimental Results

This document describes the automated test suite, loopback UDP demo, benchmark script, and reproducible `aioquic` comparison experiments.

For environment installation steps (Linux/macOS and Windows PowerShell), see [GETTING_STARTED.md](GETTING_STARTED.md).

---

## 1. Unit & Attack Tests (`tests/test_nxp.py`)

Run with:
```bash
# Linux / macOS
.venv/bin/python -m unittest -v tests.test_nxp

# Windows PowerShell
.\.venv\Scripts\python -m unittest -v tests.test_nxp
```

The suite contains **12 tests**:

| Test | What it verifies |
| --- | --- |
| `test_handshake_is_one_rtt` | Handshake completes in `< 0.13 s` at 100 ms RTT |
| `test_cookie_adds_one_rtt` | Stateless cookie retry completes in `0.20–0.23 s` at 100 ms RTT |
| `test_transfer_under_loss_reorder_duplication` | 200 KB transfer succeeds intact at 1%, 5%, and 15% loss with jitter and duplication |
| `test_flow_control_window_slides` | 1 MB transfer succeeds across multiple `256 KiB` stream window updates |
| `test_wrong_server_identity_rejected` | Mismatched pinned identity aborts with `"server identity verification failed"` |
| `test_retransmits_respect_amplification_limit` | 50 spoofed fragment replays never cause `tx > 3 * rx` |
| `test_tampered_server_flight_rejected` | Flipping a bit in `SH` prevents connection establishment |
| `test_replay_and_forgery_ignored` | Replayed and forged `DATA` packets from another IP do not alter stream state or `peer` |
| `test_migration_after_path_validation` | Changing client address triggers `PATH_CHALLENGE`/`PATH_RESPONSE` and finishes stream 4 |
| `test_deadline_message_expires` | Message with 50 ms TTL sent during 1 s outage is never delivered (`expired_msgs == 1`) |
| `test_largest_message_is_delivered` | Maximum `CHUNK` (1,091 B) message is delivered cleanly |
| `test_parsers_survive_garbage` | 3,000 random malformed inputs per packet type and frame parser do not crash the endpoints |

### Upstream Verification Record
- **Environment:** Linux, Python 3.13.14 (clean `.venv`), `cryptography 51.0.1`
- **Unit tests:** 12 / 12 passed
- **`demo.py`:** 4 MiB transferred over loopback UDP with matching SHA-256

---

## 2. Real UDP Loopback Demo (`demo.py`)

```bash
# Linux / macOS
.venv/bin/python demo.py

# Windows PowerShell
.\.venv\Scripts\python demo.py
```

`demo.py` spins up a real `Server(ident, require_cookie=True)` and `Client` bound to `127.0.0.1`, performs the hybrid PQ handshake with cookie retry, sends a **4 MiB** random stream plus a deadline telemetry message (`b"telemetry"`, `ttl=0.5`), and verifies the end-to-end SHA-256 digest.

---

## 3. CPU Cost & Quick Goodput Benchmark (`bench.py`)

```bash
# Linux / macOS
.venv/bin/python bench.py

# Windows PowerShell
.\.venv\Scripts\python bench.py
```

Measures:
- 1 MB simulated transfer goodput (20 Mbit/s bottleneck, median of 5 seeds) across 20 ms / 100 ms RTT and 0–5% loss.
- Per-operation CPU cost (200 iterations each) for `ClientKex`, `server_kex`, `finish`, `sign`, and `verify`.
- `ClientHello` / `ServerHello` wire bytes and handshake amplification factor.

---

## 4. Reproducible Experiments (`experiments/run.py`)

Requires `aioquic==1.10.0` (included in `requirements.txt`). Each command regenerates the corresponding file in `results/`:

| Command | Output CSV | Description |
| --- | --- | --- |
| `python -m experiments.run bulk20` | `results/bulk_20ms.csv` | 1 MB transfer, 20 ms RTT, 20 Mbit/s, 15 seeds (`nxp`, `quic`, `nobackoff`, `timerack`) |
| `python -m experiments.run bulk100` | `results/bulk_100ms.csv` | Same as above at 100 ms RTT |
| `python -m experiments.run messages` | `results/messages.csv` | 900 × 1 KB messages at 30 msg/s, 100 ms RTT, 2 Mbit/s (`deadline` 200 ms TTL vs `reliable`) |
| `python -m experiments.run handshake` | `results/handshake.csv` | 100 seeds per loss rate (0–20%), 100 ms RTT (`nxp` vs `quic`) |

---

## 5. Summary of Recorded Results (`results/`)

### Bulk Transfer Goodput (Mean Mbit/s, n = 15)

| RTT | Loss | `nxp` | `quic` (`aioquic` Reno) | `nobackoff` (ablation) | `timerack` (ablation) |
| --- | --- | --- | --- | --- | --- |
| 20 ms | 0% | 17.13 | 17.47 | 17.13 | 16.36 |
| 20 ms | 1% | 6.51 | 8.62 | 15.38 | 5.11 |
| 20 ms | 5% | 1.88 | 2.10 | 13.72 | 1.31 |
| 100 ms | 0% | 7.58 | 9.65 | 7.58 | 7.31 |
| 100 ms | 1% | 1.97 | 2.01 | 6.25 | 1.50 |
| 100 ms | 5% | 0.44 | 0.49 | 4.97 | 0.39 |

Switching from timer-only ACKs (`timerack`) to every-2nd-packet ACKs (`nxp`) consistently improves goodput under loss and brings NXP close to `aioquic` Reno.

### Deadline Messages vs. Reliable (100 ms RTT, 200 ms Deadline)

| Loss | Mode | On-Time % | Delivered % | p99 Latency | Wire MB |
| --- | --- | --- | --- | --- | --- |
| 1% | `deadline` | 99.1% | 100.0% | 116 ms | 1.02 |
| 1% | `reliable` | 99.1% | 100.0% | 116 ms | 1.02 |
| 5% | `deadline` | 85.8% | 95.0% | 243 ms | 1.10 |
| 5% | `reliable` | 66.2% | 100.0% | 861 ms | 1.14 |
| 10% | `deadline` | 53.3% | 76.3% | 252 ms | 0.92 |
| 10% | `reliable` | 9.0% | 95.7% | 6,286 ms | 1.14 |

### Handshake Completion (100 ms RTT, 100 Seeds)

| Loss | `nxp` Median / p95 | `nxp` OK | `nxp` Bytes | `quic` Median / p95 | `quic` OK | `quic` Bytes |
| --- | --- | --- | --- | --- | --- | --- |
| 0% | 103 ms / 103 ms | 100/100 | 7,046 B | 102 ms / 102 ms | 100/100 | 6,000 B |
| 5% | 103 ms / 403 ms | 100/100 | 7,046 B | 102 ms / 408 ms | 100/100 | 6,000 B |
| 10% | 253 ms / 1,003 ms | 100/100 | 8,246 B | 102 ms / 523 ms | 100/100 | 6,000 B |
| 20% | 403 ms / 2,203 ms | 99/100 | 14,051 B | 217 ms / 893 ms | 100/100 | 9,024 B |
