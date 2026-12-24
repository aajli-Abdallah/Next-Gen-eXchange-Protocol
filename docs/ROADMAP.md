# Roadmap

Milestones for **Next-Gen eXchange Protocol (NXP)**.

## Completed — v1.0.0 (2026-12-23)

- [x] Hybrid post-quantum handshake (`ML-KEM-768 + X25519` and `ML-DSA-65 + Ed25519`)
- [x] Stateless 30 s cookie retry (including epoch-0 fix) and 3x anti-amplification budget on resends
- [x] Multiplexed reliable streams with sliding-window flow control (`256 KiB` / stream)
- [x] Deadline-bounded messages (`send_message` with TTL expiry)
- [x] Loss recovery, NewReno congestion control, pacing, and every-2nd-packet ACKs
- [x] Validated path migration (`PATH_CHALLENGE` / `PATH_RESPONSE`)
- [x] Deterministic virtual-clock simulator, 12 unit/attack tests, and real loopback UDP demo
- [x] Reproducible `aioquic` comparison experiments and raw CSV datasets
- [x] Tamarin 1.12.0 symbolic verification of handshake properties

## Planned — Next Iterations

- [ ] Harden `RETRY` handling so stale or spoofed cookies do not permanently stall the handshake
- [ ] Enforce stream finality (`FIN`) against conflicting or out-of-range frames
- [ ] Reset `ssthresh`, `srtt`, `rttvar`, and `pacing_at` upon validated path migration
- [ ] Prevent large queued messages from head-of-line blocking smaller messages behind `control` frames
- [ ] Add optional mutual (client) authentication and verify it in Tamarin
- [ ] Validate setup, tests, and loopback demo on Windows and macOS
- [ ] Improve handshake loss recovery under high packet loss (20%+)
