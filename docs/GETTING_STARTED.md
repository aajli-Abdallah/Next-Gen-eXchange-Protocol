# Getting Started & Test Setup

This guide walks you through setting up a clean Python virtual environment, installing dependencies, running the test suite, and launching the loopback UDP demo for **Next-Gen eXchange Protocol (NXP) v1.0.0**.

---

## 1. Prerequisites

- **Python 3.10+** (Python **3.13** recommended).
- **Prebuilt `cryptography>=51` wheel** for your platform (needed for `ML-KEM-768` and `ML-DSA-65`).
- Optional: **`aioquic==1.10.0`** (only for running the comparison experiments in `experiments/`).
- Optional: **Tamarin Prover 1.12.0 + Maude** (only for re-checking `formal/nxp_handshake.spthy`).

> **Platform verification status:** Release `v1.0.0` was tested on **Linux only** using a clean **Python 3.13.14** virtual environment with **`cryptography 51.0.1`**, where all **12 tests passed** and `demo.py` transferred **4 MiB** with a matching SHA-256. Windows and macOS have not yet been verified upstream.

---

## 2. Step-by-Step Setup & Tests

Calling the virtual environment's Python interpreter directly avoids shell activation problems and leaves your system Python untouched.

> Do **not** use `--break-system-packages` on a managed Linux distribution.

### Linux or macOS

From the repository root (`Next-Gen-eXchange-Protocol/`):

```bash
python3 -m venv .venv
.venv/bin/python -m pip install "cryptography>=51"
.venv/bin/python -m unittest -v tests.test_nxp
.venv/bin/python demo.py
```

### Windows (PowerShell)

From the repository root (`Next-Gen-eXchange-Protocol\`):

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python -m pip install "cryptography>=51"
.\.venv\Scripts\python -m unittest -v tests.test_nxp
.\.venv\Scripts\python demo.py
```

---

## 3. Running Benchmarks & Experiments (Optional)

`requirements.txt` installs `aioquic==1.10.0` in addition to `cryptography>=51`. You only need `aioquic` if you plan to run the comparison experiments against QUIC.

### Linux or macOS
```bash
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python bench.py
.venv/bin/python -m experiments.run bulk20
.venv/bin/python -m experiments.run bulk100
.venv/bin/python -m experiments.run messages
.venv/bin/python -m experiments.run handshake
```

### Windows (PowerShell)
```powershell
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python bench.py
.\.venv\Scripts\python -m experiments.run bulk20
.\.venv\Scripts\python -m experiments.run bulk100
.\.venv\Scripts\python -m experiments.run messages
.\.venv\Scripts\python -m experiments.run handshake
```

---

## 4. Running the Tamarin Formal Proof (Optional)

```bash
tamarin-prover formal/nxp_handshake.spthy --prove
```

Expected output matches `results/tamarin_summary.txt`: `executable`, `server_authentication`, `hybrid_secrecy_with_forward_secrecy`, and `both_broken_attack` verified; `client_authentication` falsified (expected for v1.0.0).

---

## 5. Troubleshooting

### `ModuleNotFoundError: No module named 'cryptography'`
Your system Python does not have `cryptography` installed (or you invoked `python` instead of the venv interpreter). Create `.venv` and run commands using `.venv/bin/python` (Linux/macOS) or `.\.venv\Scripts\python` (Windows).

### Debian / Ubuntu: `venv` creation fails
Install the matching venv package for your Python version:
```bash
sudo apt install python3.13-venv
```

### `pip` tries to compile `cryptography` from source
This means `pip` did not find a prebuilt wheel for your platform.
1. Upgrade `pip` inside the venv first:
   - Linux/macOS: `.venv/bin/python -m pip install --upgrade pip`
   - Windows: `.\.venv\Scripts\python -m pip install --upgrade pip`
2. Retry installing `"cryptography>=51"`.
3. If it still fails to find a wheel, note your **OS**, **CPU architecture**, and the **full error message** when reporting the issue.
