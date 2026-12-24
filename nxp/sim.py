# (c) 2026 AAJLI Abdallah <ingenieur.aajli@gmail.com> - https://aajli.com - https://github.com/aajli-Abdallah
"""Deterministic network simulator with a virtual clock."""
import heapq, random
from .crypto import Identity
from .endpoint import Client, Server

CADDR, SADDR = ("10.0.0.1", 5000), ("10.0.0.2", 4433)

class Net:
    def __init__(self, client, server, rtt=0.05, loss=0.0, mbps=20, jitter=0.0,
                 dup=0.0, seed=1, tamper=None):
        self.client, self.server, self.now = client, server, 0.0
        self.rtt, self.loss, self.jitter, self.dup = rtt, loss, jitter, dup
        self.rate, self.tamper = mbps * 125000, tamper
        self.rng, self.q, self.n = random.Random(seed), [], 0
        self.link_free = {"c": 0.0, "s": 0.0}
        self.caddr, self.wire_bytes, self.log = CADDR, 0, []

    def _push(self, side, pkt, dst, src):
        self.wire_bytes += len(pkt)
        self.log.append(pkt)
        start = max(self.now, self.link_free[side])
        if start - self.now > 0.1:                     # 100 ms drop-tail queue
            return
        self.link_free[side] = start + len(pkt) / self.rate
        if self.rng.random() < self.loss:
            return
        if self.tamper:
            pkt = self.tamper(pkt)
        for _ in range(2 if self.rng.random() < self.dup else 1):
            t = self.link_free[side] + self.rtt / 2 + self.rng.random() * self.jitter
            self.n += 1
            heapq.heappush(self.q, (t, self.n, dst, src, pkt))

    def run(self, until, timeout=60.0, step=0.001):
        while self.now < timeout:
            for pkt, _ in self.client.poll(self.now):
                self._push("c", pkt, "s", self.caddr)
            for pkt, addr in self.server.poll(self.now):
                if addr == self.caddr:                 # stale address = lost
                    self._push("s", pkt, "c", SADDR)
            if until():
                return True
            self.now += step
            while self.q and self.q[0][0] <= self.now:
                _, _, dst, src, pkt = heapq.heappop(self.q)
                (self.server if dst == "s" else self.client).receive(pkt, src, self.now)
        return False

def pair(require_cookie=False, **kw):
    ident = Identity()
    client = Client(SADDR, ident.public())
    server = Server(ident, require_cookie=require_cookie)
    return Net(client, server, **kw)

def connected(net):
    return (net.client.conn is not None and net.client.conn.largest_rx >= 0
            and len(net.server.conns) == 1)

def server_conn(net):
    return next(iter(net.server.conns.values()))
