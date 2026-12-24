# (c) 2026 AAJLI Abdallah <ingenieur.aajli@gmail.com> - https://aajli.com - https://github.com/aajli-Abdallah
"""Reproducible experiments on the virtual-clock simulator.  python -m experiments.run NAME"""
import csv, math, os, statistics, sys
from nxp import connection as N
from nxp.sim import pair, connected, server_conn
from experiments.quic_baseline import quic_pair

SIZE, SEEDS = 1_000_000, range(1, 16)

class TimerAck(N.Connection):
    """Ablation: the pre-release acknowledgement policy (10 ms timer only)."""
    ACK_EVERY = 10 ** 9

class NoBackoff(N.Connection):
    """Ablation: retransmits normally but never shrinks the congestion window."""
    def _detect_loss(self, now):
        before = self.cwnd, self.ssthresh
        super()._detect_loss(now)
        self.cwnd, self.ssthresh = max(self.cwnd, before[0]), before[1]

def bulk(variant, rtt, loss, seed):
    kw = dict(rtt=rtt, loss=loss, seed=seed, mbps=20)
    if variant == "quic":
        net = quic_pair(**kw)
        assert net.run(lambda: net.client.connected, 120)
        t0 = net.now
        sid = net.client.q.get_next_available_stream_id()
        net.client.q.send_stream_data(sid, os.urandom(SIZE), end_stream=True)
        assert net.run(lambda: net.server.done, t0 + 600)
        assert net.server.received == SIZE
    else:
        net = pair(**kw)
        assert net.run(lambda: connected(net), 120)
        if variant == "nobackoff":
            net.client.conn.__class__ = NoBackoff
        if variant == "timerack":
            server_conn(net).__class__ = TimerAck
        t0 = net.now
        net.client.conn.send(0, os.urandom(SIZE), fin=True)
        sc = server_conn(net)
        assert net.run(lambda: 0 in sc.streams and sc.streams[0].complete, t0 + 600)
    return SIZE * 8 / (net.now - t0) / 1e6

def ci95(xs):
    """Half-width of the 95% t interval (n = 15, t = 2.145)."""
    return 2.145 * statistics.stdev(xs) / math.sqrt(len(xs))

def exp_bulk(rtt):
    rows = []
    for variant in ("nxp", "quic", "nobackoff", "timerack"):
        for loss in (0, .005, .01, .02, .03, .05):
            xs = [bulk(variant, rtt, loss, s) for s in SEEDS]
            rows.append((variant, int(rtt * 1000), loss * 100,
                         round(statistics.mean(xs), 2), round(ci95(xs), 2)))
            print(*rows[-1], flush=True)
    save(f"bulk_{int(rtt*1000)}ms", ("variant", "rtt_ms", "loss_pct", "mean_mbps", "ci95"), rows)

def messages(ttl, loss, seed, count=900, deadline=0.2):
    net = pair(rtt=0.1, loss=0, seed=seed, mbps=2)
    assert net.run(lambda: connected(net))
    net.loss = loss
    c, sc = net.client.conn, server_conn(net)
    start, born, arrived = net.now, [], {}
    def tick():
        while len(born) < count and net.now >= start + len(born) / 30:
            born.append(net.now)
            c.send_message(len(born).to_bytes(4, "big") + bytes(996), net.now, ttl)
        for m in sc.inbox:
            arrived.setdefault(int.from_bytes(m[:4], "big") - 1, net.now)
        sc.inbox.clear()
        return False
    net.run(tick, start + count / 30 + 5)
    lat = sorted(t - born[i] for i, t in arrived.items())
    return (sum(x <= deadline for x in lat) / count, len(arrived) / count,
            lat[int(.99 * (len(lat) - 1))], net.wire_bytes / 1e6)

def exp_messages():
    rows = []
    for loss in (.01, .03, .05, .10):
        for name, ttl in (("deadline", 0.2), ("reliable", 1e9)):
            r = [messages(ttl, loss, s) for s in range(1, 11)]
            m = [statistics.mean(col) for col in zip(*r)]
            rows.append((name, loss * 100, round(m[0] * 100, 1), round(m[1] * 100, 1),
                         round(m[2] * 1000), round(m[3], 2)))
            print(*rows[-1], flush=True)
    save("messages", ("mode", "loss_pct", "on_time_pct", "delivered_pct", "p99_ms", "wire_MB"), rows)

def exp_handshake():
    rows = []
    for name in ("nxp", "quic"):
        for loss in (0, .05, .10, .20):
            ts, size = [], []
            for seed in range(1, 101):
                if name == "nxp":
                    net = pair(rtt=0.1, loss=loss, seed=seed)
                    ok = net.run(lambda: net.client.conn is not None, 30)
                else:
                    net = quic_pair(rtt=0.1, loss=loss, seed=seed)
                    ok = net.run(lambda: net.client.connected, 30)
                ts.append(net.now * 1000 if ok else float("inf"))
                size.append(net.wire_bytes)
            ts.sort()
            rows.append((name, loss * 100, round(statistics.median(ts)), round(ts[94]),
                         sum(map(math.isfinite, ts)), round(statistics.median(size))))
            print(*rows[-1], flush=True)
    save("handshake", ("variant", "loss_pct", "median_ms", "p95_ms", "ok_of_100", "median_bytes"), rows)

def save(name, head, rows):
    with open(f"results/{name}.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(head); w.writerows(rows)

if __name__ == "__main__":
    {"bulk20": lambda: exp_bulk(.02), "bulk100": lambda: exp_bulk(.1),
     "messages": exp_messages, "handshake": exp_handshake}[sys.argv[1]]()
