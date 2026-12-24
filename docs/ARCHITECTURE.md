# Architecture & Protocol Walkthrough

This document explains **Next-Gen eXchange Protocol (NXP) v1.0.0** step by step, from raw wire bytes to a full connected transport session.

---

## 1. High-Level Design (Sans-I/O)

NXP separates **protocol logic** from **network I/O**. Neither `Client`, `Server`, nor `Connection` opens sockets or reads the wall clock. Instead, every endpoint follows the same two-method contract:

1. `receive(pkt, addr, now)` — feed an incoming UDP datagram, its source address, and the current timestamp (monotonic seconds).
2. `poll(now)` — run timers (retransmits, ACKs, pacing, idle expiry, cleanup) and return a list of `(datagram, addr)` tuples to transmit.

Because of this separation, the **exact same protocol code** runs in:
- `demo.py` over real `asyncio` UDP loopback sockets.
- `nxp/sim.py` inside a deterministic virtual-clock network simulator.
- `tests/test_nxp.py` and `experiments/run.py` with fixed random seeds.

---

## 2. Module Map

```text
nxp/
├── __init__.py       # Package version ("1.0.0")
├── wire.py           # Packet types, frame codecs, fragmentation & Reassembler
├── crypto.py         # Hybrid identity, hybrid KEM, HKDF, AES-256-GCM, header protection
├── connection.py     # Stream & Connection: reliability, NewReno, deadlines, migration
├── endpoint.py       # Client & Server handshake state machines, cookies, CID demux
└── sim.py            # Deterministic virtual-clock network simulator (Net)
```

---

## 3. Packet & Frame Formats (`nxp/wire.py`)

All integers are **big-endian**. Maximum datagram size is `MAX_DGRAM = 1200` bytes.

### Packet Types (First Byte)
| Byte | Constant | Purpose |
| --- | --- | --- |
| `0x01` | `CH` | ClientHello (fragmented) |
| `0x02` | `SH` | ServerHello + encrypted auth/finish (fragmented) |
| `0x03` | `CFIN` | Client Finished (41 B: type + 8 B CID + 32 B HMAC) |
| `0x04` | `RETRY` | Stateless cookie retry |
| `0x40` | `DATA` | Encrypted application/control datagram |

### Handshake Fragmentation
Because hybrid post-quantum keys and signatures exceed one UDP MTU, `CH` and `SH` are fragmented with a 15-byte header (`!B8sHHH`):
- `type` (1 B), `cid` (8 B), `total_len` (2 B), `offset` (2 B), `frag_len` (2 B).
- `HS_CHUNK = 1200 - 15 = 1185` bytes.
- `CH_PADDED = 2 * HS_CHUNK = 2370` bytes so the client earns a sufficient anti-amplification budget.
- `Reassembler` rejects mismatched totals, out-of-range offsets, non-aligned offsets, and messages larger than `MAX_HS_MSG = 8192` bytes.

### Data Datagram Layout
```text
[ type: 1 B (0x40) ][ cid: 8 B ][ masked packet number: 4 B ][ AES-256-GCM ciphertext + 16 B tag ]
```
- Header + PN + tag overhead = `9 + 4 + 16 = 29` bytes.
- Maximum plaintext payload per packet: `PAYLOAD = 1171` bytes.
- Default stream/message chunk budget: `CHUNK = PAYLOAD - 80 = 1091` bytes (leaving room for ACKs).

### Frame Types Inside `DATA`
| ID | Name | Purpose |
| --- | --- | --- |
| `1` | `PING` | Keepalive / handshake confirmation / PTO probe |
| `2` | `ACK` | Ack delay (µs) + up to 32 `[lo, hi]` packet-number ranges |
| `3` | `STREAM` | Reliable ordered byte chunk (`sid`, `off`, `fin`, `data`) |
| `4` | `MSG` | Single-packet deadline message (`mid`, `data`) |
| `5` | `MAX_DATA` | Per-stream flow-control credit update (`sid`, `limit`) |
| `6` | `PATH_CHALLENGE` | 8-byte nonce sent to validate a candidate peer address |
| `7` | `PATH_RESPONSE` | Echoes the 8-byte challenge nonce |
| `8` | `CLOSE` | Graceful connection close with 16-bit code |

---

## 4. Step-by-Step Packet Flow

### Step 1: Handshake (`nxp/endpoint.py`)
1. `Client` generates an 8-byte `cid`, a random 32-byte nonce, and a hybrid `ClientKex` share (`ML-KEM-768` public key + `X25519` public key), pads it to `2370` bytes, and sends fragmented `CH` packets.
2. If `Server(..., require_cookie=True)` is enabled and the cookie is missing or expired (30 s epochs, checking current and previous epoch), the server immediately responds with `RETRY` containing `epoch + HMAC(cookie_key, addr || cid || rnd || epoch)` without allocating state or running public-key crypto.
3. On a valid `CH`, the server performs `server_kex`, signs `sha(th1, server_pub)` with **both** `Ed25519` and `ML-DSA-65`, encrypts `(sig + s_fin)` under `s_hs`, and sends the fragmented `SH` flight (~4.6 KiB across 4 datagrams).
4. `Client` decapsulates/exchanges to obtain the shared secret `ss`, opens the encrypted `SH` payload, verifies **both** signatures against the pinned server identity, verifies `s_fin`, derives application keys (`c ap` / `s ap`), and sends `CFIN`.
5. `Server` validates `CFIN`, promotes the connection into `self.conns`, and queues a `PING` frame to confirm the handshake to the client.

### Step 2: Streams & Flow Control (`nxp/connection.py`)
- Applications call `conn.send(sid, data, fin=...)` on up to `MAX_STREAMS = 64` streams.
- Each stream has a `256 KiB` sliding receive window (`STREAM_WINDOW`).
- As `read_off` passes half the advertised window, the receiver emits `MAX_DATA` to extend credit.
- Out-of-order chunks are held in `Stream.chunks` (capped at `2 * STREAM_WINDOW`) and drained in order as gaps close.

### Step 3: Deadline-Bounded Messages
- Applications call `conn.send_message(data, now, ttl)` for payloads up to `CHUNK = 1091` bytes.
- If a message expires (`deadline <= now`) before transmission or during loss requeuing, it is silently dropped and `stats["expired_msgs"]` is incremented.
- Deduplication tracks a sliding window of 4,096 message IDs (`seen_mids`).

### Step 4: Loss Recovery, NewReno & Pacing
- **ACK policy:** `ACK_EVERY = 2` (immediate ACK on every 2nd ACK-eliciting packet) or `ACK_DELAY = 0.010` s.
- **RTT estimation:** Tracks `min_rtt`, `srtt`, and `rttvar` with ack-delay adjustment (capped at 25 ms).
- **Loss detection:** Marks unacked packets `< largest_acked` as lost when `largest_acked - p >= 3` or `now - t >= max(srtt * 9/8, 0.005)`.
- **NewReno:** Starts at `cwnd = 10 * MSS`. Slow start adds `size` per acked byte; congestion avoidance adds `MSS * size / cwnd`. On loss (once per round trip), `cwnd = ssthresh = max(cwnd / 2, 2 * MSS)`.
- **Pacing:** Spaces outgoing packets by `gap = srtt * MSS / (1.25 * cwnd)`.
- **PTO:** Probes with the oldest unacked packet after `(srtt + max(4 * rttvar, 0.001) + 0.025) * 2 ** pto_count` (capped at `pto_count = 6`).

### Step 5: Path Migration
- If a **newest** authenticated packet (`pn > largest_rx`) arrives from a new `addr != self.peer`, the connection sends an 8-byte `PATH_CHALLENGE` to `addr` without switching yet.
- Only after a matching `PATH_RESPONSE` returns from that same `addr` does `self.peer` update to the new address.

---

## 5. Known v1.0.0 Architectural Notes

- Server-authenticated only (no client certificates/identities in v1.0.0).
- `Client.receive()` only accepts the first `RETRY` (`and not self.cookie`), so a spoofed or stale cookie stalls the handshake.
- `Stream.receive()` does not yet enforce stream finality (`FIN`) against conflicting later frames.
- Path migration resets `cwnd` and `min_rtt`, but retains `ssthresh`, `srtt`, `rttvar`, `recovery_start`, and `pacing_at` from the previous path.
- Large queued messages at index `0` can temporarily stop smaller messages behind them when `control` frames reduce `room`.
