# (c) 2026 AAJLI Abdallah <ingenieur.aajli@gmail.com> - https://aajli.com - https://github.com/aajli-Abdallah
"""Sans-I/O NXP connection: feed datagrams and time in, take datagrams out."""
import struct
from . import crypto as C, wire as W

HDR = 9                        # type(1) + connection id(8)
OVERHEAD = HDR + 4 + 16
PAYLOAD = W.MAX_DGRAM - OVERHEAD
CHUNK = PAYLOAD - 80           # leaves room for an ACK next to stream data
MSS = W.MAX_DGRAM
STREAM_WINDOW = 256 * 1024
MAX_STREAMS = 64
IDLE_TIMEOUT = 30.0

class Stream:
    def __init__(self):
        # send side
        self.out, self.base, self.next, self.fin, self.fin_sent = bytearray(), 0, 0, False, False
        self.limit, self.lost = STREAM_WINDOW, []
        # receive side
        self.chunks, self.read_off, self.data, self.final = {}, 0, bytearray(), None
        self.advertised = STREAM_WINDOW

    def receive(self, off, data, fin):
        end = off + len(data)
        if end > self.advertised:
            raise ValueError("flow control violation")
        if fin:
            self.final = end
        if end > self.read_off and len(data) > len(self.chunks.get(off, b"")):
            if sum(map(len, self.chunks.values())) + len(data) > 2 * STREAM_WINDOW:
                raise ValueError("reassembly buffer limit")
            self.chunks[off] = data
        for o in sorted(self.chunks):
            if o > self.read_off:
                break
            d = self.chunks.pop(o)
            fresh = d[self.read_off - o:]
            self.data += fresh
            self.read_off += len(fresh)

    @property
    def complete(self):
        return self.final is not None and self.read_off >= self.final

class Connection:
    ACK_EVERY = 2              # acknowledge every 2nd packet, else after ACK_DELAY
    ACK_DELAY = 0.010

    def __init__(self, is_client, cid, peer, send_keys=None, recv_keys=None):
        self.is_client, self.cid, self.peer = is_client, cid, peer
        self.tx, self.rx = send_keys, recv_keys
        self.established = self.closed = False
        self.out = []                                  # (datagram, address)
        # receive state
        self.seen, self.floor, self.ack_due, self.largest_rx = set(), -1, None, -1
        self.unacked, self.largest_rx_at = 0, 0.0
        # send / recovery state
        self.pn, self.sent, self.largest_acked = 0, {}, -1
        self.srtt, self.rttvar, self.min_rtt, self.pto_count = 0.1, 0.05, None, 0
        self.cwnd, self.ssthresh, self.in_flight = 10 * MSS, float("inf"), 0
        self.recovery_start, self.pacing_at = -1.0, 0.0
        self.streams, self.control, self.messages = {}, [], []
        self.inbox, self.next_mid, self.seen_mids = [], 0, set()
        self.last_rx, self.challenge = None, None
        self.stats = {"sent": 0, "retransmitted": 0, "expired_msgs": 0, "dropped_auth": 0}

    # ---- application API -------------------------------------------------
    def stream(self, sid):
        if sid not in self.streams:
            if len(self.streams) >= MAX_STREAMS:
                raise ValueError("stream limit")
            self.streams[sid] = Stream()
        return self.streams[sid]

    def send(self, sid, data, fin=False):
        s = self.stream(sid)
        s.out += data
        s.fin = s.fin or fin

    def send_message(self, data, now, ttl):
        """Reliable until now+ttl, then silently abandoned."""
        if len(data) > CHUNK:
            raise ValueError("message larger than one packet")
        self.messages.append((self.next_mid, bytes(data), now + ttl))
        self.next_mid += 1

    # ---- receive ---------------------------------------------------------
    def receive(self, pkt, addr, now):
        if self.closed or self.rx is None or len(pkt) < OVERHEAD or pkt[0] != W.DATA:
            return
        res = self.rx.open(pkt, HDR)
        if res is None:
            self.stats["dropped_auth"] += 1
            return
        pn, plain = res
        if pn <= self.floor or pn in self.seen:        # replay or duplicate
            return
        self.seen.add(pn)
        if len(self.seen) > 2048:
            self.floor = sorted(self.seen)[1023]
            self.seen = {p for p in self.seen if p > self.floor}
        self.last_rx, self.established = now, True
        newest = pn > self.largest_rx
        if newest:
            self.largest_rx_at = now
        eliciting = False
        self.largest_rx = max(self.largest_rx, pn)
        try:
            for f in W.parse_frames(plain):
                self._frame(f, addr, now)
                eliciting = eliciting or f[0] != W.ACK
        except ValueError:
            self.close(1)
            return
        if eliciting:
            self.unacked += 1
            if self.unacked >= self.ACK_EVERY:
                self.ack_due = now
            elif self.ack_due is None:
                self.ack_due = now + self.ACK_DELAY
        # Migration: only newest packets, and only after the new path answers.
        if self.challenge and now - self.challenge[2] > 3 * self.srtt:
            self.challenge = None                       # lost: allow a retry
        if addr != self.peer and newest and self.challenge is None:
            self.challenge = (C.random(8), addr, now)
            self._emit(bytes([W.PATH_CHALLENGE]) + self.challenge[0], now,
                       addr=addr, track=False)

    def _frame(self, f, addr, now):
        t = f[0]
        if t == W.ACK:
            self._on_ack(f[1], f[2], now)
        elif t == W.STREAM:
            _, sid, off, data, fin = f
            s = self.stream(sid)
            s.receive(off, data, fin)
            if s.read_off > s.advertised - STREAM_WINDOW // 2:
                s.advertised = s.read_off + STREAM_WINDOW
                self.control.append(W.f_max_data(sid, s.advertised))
        elif t == W.MSG:
            mid = f[1]
            if mid not in self.seen_mids and mid > max(self.seen_mids, default=0) - 4096:
                self.seen_mids.add(mid)
                if len(self.seen_mids) > 8192:
                    top = max(self.seen_mids)
                    self.seen_mids = {m for m in self.seen_mids if m > top - 4096}
                self.inbox.append(f[2])
        elif t == W.MAX_DATA:
            s = self.stream(f[1])
            s.limit = max(s.limit, f[2])
        elif t == W.PATH_CHALLENGE:
            self._emit(bytes([W.PATH_RESPONSE]) + f[1], now, addr=addr, track=False)
        elif t == W.PATH_RESPONSE:
            if self.challenge and f[1] == self.challenge[0] and addr == self.challenge[1]:
                self.peer, self.challenge = addr, None
                self.cwnd, self.min_rtt = 10 * MSS, None   # new path, new estimates
        elif t == W.CLOSE:
            self.closed = True

    # ---- loss detection and congestion control (after RFC 9002) ---------
    def _on_ack(self, delay_us, ranges, now):
        newly = [p for p in self.sent
                 if any(lo <= p <= hi for lo, hi in ranges)]
        if not newly:
            return
        top = max(newly)
        sample = now - self.sent[top][0]
        first = self.min_rtt is None
        self.min_rtt = sample if first else min(self.min_rtt, sample)
        adj = sample - min(delay_us / 1e6, 0.025)
        adj = adj if adj >= self.min_rtt else sample
        if first:
            self.srtt, self.rttvar = adj, adj / 2
        else:
            self.rttvar = 0.75 * self.rttvar + 0.25 * abs(self.srtt - adj)
            self.srtt = 0.875 * self.srtt + 0.125 * adj
        self.largest_acked = max(self.largest_acked, top)
        for p in newly:
            sent_at, size, _ = self.sent.pop(p)
            self.in_flight -= size
            if sent_at > self.recovery_start:
                self.cwnd += size if self.cwnd < self.ssthresh else MSS * size / self.cwnd
        self.pto_count = 0
        self._detect_loss(now)

    def _detect_loss(self, now):
        limit = max(self.srtt * 9 / 8, 0.005)
        for p in [p for p, (t, _, _) in self.sent.items()
                  if p < self.largest_acked and
                  (self.largest_acked - p >= 3 or now - t >= limit)]:
            sent_at, size, items = self.sent.pop(p)
            self.in_flight -= size
            self._requeue(items, now)
            if sent_at > self.recovery_start:          # once per round trip
                self.recovery_start = now
                self.cwnd = self.ssthresh = max(self.cwnd / 2, 2 * MSS)

    def _requeue(self, items, now):
        self.stats["retransmitted"] += len(items)
        for kind, *x in items:
            if kind == "stream":
                self.streams[x[0]].lost.append(tuple(x[1:]))
            elif kind == "msg":
                if x[2] > now:
                    self.messages.insert(0, tuple(x))
                else:
                    self.stats["expired_msgs"] += 1
            elif kind == "ctl":
                self.control.append(x[0])

    def _pto(self):
        return (self.srtt + max(4 * self.rttvar, 0.001) + 0.025) * 2 ** self.pto_count

    # ---- send ------------------------------------------------------------
    def _ack_frame(self, now):
        ranges = []
        for p in sorted(self.seen, reverse=True):
            if ranges and ranges[-1][0] == p + 1:
                ranges[-1][0] = p
            elif len(ranges) == 32:
                break
            else:
                ranges.append([p, p])
        delay = max(0, int((now - self.largest_rx_at) * 1e6))
        return W.f_ack(ranges, delay)

    def _emit(self, plain, now, items=(), addr=None, track=True):
        if self.pn >= 2 ** 32 - 1:
            self.closed = True                          # never reuse a nonce
            return
        pkt = self.tx.seal(bytes([W.DATA]) + self.cid, self.pn, plain)
        if track:
            self.sent[self.pn] = (now, len(pkt), list(items))
            self.in_flight += len(pkt)
        self.pn += 1
        self.stats["sent"] += 1
        self.out.append((pkt, addr or self.peer))

    def _next_payload(self, now):
        frames, items, room = [], [], PAYLOAD
        while self.control and len(self.control[0]) <= room:
            f = self.control.pop(0)
            frames.append(f); items.append(("ctl", f)); room -= len(f)
        while self.messages:
            mid, data, deadline = self.messages[0]
            if deadline <= now:
                self.messages.pop(0); self.stats["expired_msgs"] += 1
                continue
            f = W.f_msg(mid, data)
            if len(f) > room:
                break
            self.messages.pop(0)
            frames.append(f); items.append(("msg", mid, data, deadline)); room -= len(f)
        for sid, s in self.streams.items():
            n = room - 16
            if n <= 0:
                break
            if s.lost:
                off, ln, fin = s.lost.pop(0)
                if ln > n:
                    s.lost.insert(0, (off + n, ln - n, fin))
                    ln, fin = n, False
            else:
                ln = min(n, len(s.out) - s.next, s.limit - s.next)
                fin = s.fin and not s.fin_sent and s.next + ln == len(s.out)
                if ln <= 0 and not fin:
                    continue
                off, ln = s.next, max(ln, 0)
                s.next += ln
                s.fin_sent = s.fin_sent or fin
            f = W.f_stream(sid, off, bytes(s.out[off:off + ln]), fin)
            frames.append(f); items.append(("stream", sid, off, ln, fin)); room -= len(f)
        return frames, items

    def poll(self, now):
        """Run timers and return datagrams to send."""
        if self.tx and self.established and not self.closed:
            if self.last_rx is not None and now - self.last_rx > IDLE_TIMEOUT:
                self.closed = True
            self._detect_loss(now)
            if self.sent and now - max(t for t, _, _ in self.sent.values()) >= self._pto():
                self.pto_count = min(self.pto_count + 1, 6)
                p = min(self.sent)                      # probe with oldest data
                _, size, items = self.sent.pop(p)
                self.in_flight -= size
                self._requeue(items, now)
                frames, new = self._next_payload(now)
                self._emit(b"".join(frames) or W.F_PING, now, new)
            while self.in_flight + MSS <= self.cwnd and now >= self.pacing_at:
                frames, items = self._next_payload(now)
                if not frames:
                    break
                if self.ack_due is not None:          # piggyback only if it fits
                    ack = self._ack_frame(now)
                    if sum(map(len, frames)) + len(ack) <= PAYLOAD:
                        frames.append(ack); self.ack_due, self.unacked = None, 0
                self._emit(b"".join(frames), now, items)
                gap = self.srtt * MSS / (1.25 * self.cwnd)
                self.pacing_at = max(self.pacing_at, now - 8 * gap) + gap
            if self.ack_due is not None and now >= self.ack_due:
                self._emit(self._ack_frame(now), now, track=False)
                self.ack_due, self.unacked = None, 0
        out, self.out = self.out, []
        return out

    def close(self, code=0):
        if self.tx and not self.closed:
            self._emit(struct.pack("!BH", W.CLOSE, code), 0, track=False)
        self.closed = True
