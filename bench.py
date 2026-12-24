# (c) 2026 AAJLI Abdallah <ingenieur.aajli@gmail.com> - https://aajli.com - https://github.com/aajli-Abdallah
"""Simulated-network benchmark (virtual time) and handshake CPU cost."""
import os, statistics, time
from nxp import crypto as C
from nxp.sim import pair, connected, server_conn

def goodput(loss, rtt, seed, size=1_000_000):
    net = pair(loss=loss, rtt=rtt, seed=seed, mbps=20)
    assert net.run(lambda: connected(net), 120)
    t0 = net.now
    net.client.conn.send(0, os.urandom(size), fin=True)
    sc = server_conn(net)
    assert net.run(lambda: 0 in sc.streams and sc.streams[0].complete, t0 + 600)
    return size * 8 / (net.now - t0) / 1e6

if __name__ == "__main__":
    print("20 Mbit/s bottleneck, 1 MB transfer, median of 5 seeds")
    for rtt in (0.02, 0.1):
        for loss in (0, 0.01, 0.03, 0.05):
            r = statistics.median(goodput(loss, rtt, s) for s in range(1, 6))
            print(f"rtt {rtt*1000:>3.0f} ms  loss {loss:>4.0%}  {r:6.2f} Mbit/s")
    ident = C.Identity()
    def timed(name, fn, n=200):
        t = time.perf_counter()
        for _ in range(n):
            fn()
        print(f"{name:<34}{(time.perf_counter()-t)/n*1000:.3f} ms")
    th = bytes(32)
    kex = C.ClientKex(); share, _ = C.server_kex(kex.share); sig = ident.sign(th)
    timed("client keygen (ML-KEM+X25519)", C.ClientKex)
    timed("server encapsulate+DH", lambda: C.server_kex(kex.share))
    timed("client decapsulate+DH", lambda: kex.finish(share))
    timed("server sign (Ed25519+ML-DSA-65)", lambda: ident.sign(th))
    timed("client verify", lambda: C.verify(ident.public(), th, sig))
    net = pair(); net.run(lambda: connected(net))
    for d in ("c",):
        sizes = [(p[0], len(p)) for p in net.log]
    c = sum(n for t, n in sizes if t == 1); s = sum(n for t, n in sizes if t == 2)
    print(f"ClientHello {c} B, server flight {s} B, amplification {s/c:.2f}x (limit 3x)")
