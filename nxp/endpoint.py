# (c) 2026 AAJLI Abdallah <ingenieur.aajli@gmail.com> - https://aajli.com - https://github.com/aajli-Abdallah
"""Handshake state machines and server connection demultiplexing."""
import struct
from . import crypto as C, wire as W
from .connection import Connection

def _schedule(ss, th):
    hs = C.mac(C.LABEL + th, ss)                       # HKDF-Extract
    return {k: C.expand(hs, k.encode(), th) for k in ("s hs", "c fin", "s fin", "master")}

class Client:
    def __init__(self, server_addr, pinned_identity, require_alpn=b"nxp-demo"):
        self.pinned, self.peer = pinned_identity, server_addr
        self.cid, self.kex, self.random = C.random(8), C.ClientKex(), C.random()
        self.alpn, self.cookie = require_alpn, b""
        self.conn, self.reasm, self.fin = None, W.Reassembler(), None
        self.timer, self.tries, self.out, self.error = None, 0, [], None

    def _hello(self):
        body = (struct.pack("!BH", W.VERSION, len(self.cookie)) + self.cookie
                + self.random + self.kex.share
                + struct.pack("!B", len(self.alpn)) + self.alpn)
        return body + bytes(max(0, W.CH_PADDED - len(body)))

    def receive(self, pkt, addr, now):
        if not pkt:
            return
        if pkt[0] == W.RETRY and self.conn is None and not self.cookie:
            if pkt[1:9] == self.cid:
                self.cookie, self.timer = pkt[9:], None
        elif pkt[0] == W.SH and self.conn is None and pkt[1:9] == self.cid:
            msg = self.reasm.add(pkt)
            if msg:
                self._server_hello(msg, addr, now)
        elif self.conn:
            self.conn.receive(pkt, addr, now)

    def _server_hello(self, msg, addr, now):
        n = C.CT_LEN + C.X_LEN
        share, sealed = msg[:n], msg[n:]
        self.reasm = W.Reassembler()
        try:
            ss = self.kex.finish(share)
        except ValueError:
            return
        th1 = C.sha(self._hello(), self.cid, share)
        k = _schedule(ss, th1)
        res = C.Keys(k["s hs"]).open(sealed, 0)
        if res is None:                                # forged or corrupted: ignore
            return
        auth = res[1]
        sig, fin = auth[:-32], auth[-32:]
        if not C.verify(self.pinned, C.sha(th1, self.pinned), sig):
            self.error = "server identity verification failed"
            return
        th2 = C.sha(th1, sig)
        if not C.hmac.compare_digest(fin, C.mac(k["s fin"], th2)):
            self.error = "bad server finished"
            return
        th3 = C.sha(th2, fin)
        self.conn = Connection(True, self.cid, addr,
                               C.Keys(C.expand(k["master"], b"c ap", th3)),
                               C.Keys(C.expand(k["master"], b"s ap", th3)))
        self.conn.established, self.conn.last_rx = True, now
        self.fin = bytes([W.CFIN]) + self.cid + C.mac(k["c fin"], th3)
        self.out.append((self.fin, addr))
        self.timer, self.tries = now + 0.3, 0

    def poll(self, now):
        confirmed = self.conn and self.conn.largest_rx >= 0
        if not confirmed and not self.error and (self.timer is None or now >= self.timer):
            if self.tries >= 8:
                self.error = "handshake timeout"
            elif self.conn:
                self.out.append((self.fin, self.peer))
            else:
                self.out += [(p, self.peer) for p in W.fragment(W.CH, self.cid, self._hello())]
            self.timer = now + 0.3 * 2 ** self.tries
            self.tries += 1
        out, self.out = self.out, []
        if self.conn:
            out += self.conn.poll(now)
        return out

class Server:
    MAX_PENDING = 1024

    def __init__(self, identity, require_cookie=False, alpn=b"nxp-demo"):
        self.identity, self.require_cookie, self.alpn = identity, require_cookie, alpn
        self.cookie_key = C.random()
        self.partial = {}      # (addr, cid) -> (Reassembler, created)
        self.pending = {}      # cid -> handshake state awaiting client Finished
        self.conns = {}        # cid -> Connection
        self.out = []

    def _cookie(self, addr, cid, rnd, epoch):
        data = repr(addr).encode() + cid + rnd + struct.pack("!I", epoch)
        return struct.pack("!I", epoch) + C.mac(self.cookie_key, data)

    def receive(self, pkt, addr, now):
        if len(pkt) < 9:
            return
        kind, cid = pkt[0], pkt[1:9]
        if kind == W.CH:
            if cid in self.conns:
                return
            if cid in self.pending:                    # client missed our flight
                st = self.pending[cid]
                if addr != st["addr"]:
                    return
                st["rx"] += len(pkt)
                size = sum(map(len, st["flight"]))
                if now - st["sent"] > 0.2 and st["tx"] + size <= 3 * st["rx"]:
                    st["sent"], st["tx"] = now, st["tx"] + size
                    self.out += [(p, addr) for p in st["flight"]]
                return
            key = (addr, cid)
            if key not in self.partial:
                if len(self.partial) >= self.MAX_PENDING:
                    return
                self.partial[key] = (W.Reassembler(), now)
            msg = self.partial[key][0].add(pkt)
            if msg:
                del self.partial[key]
                self._client_hello(cid, msg, addr, now)
        elif kind == W.CFIN and cid in self.pending:
            st = self.pending[cid]
            if len(pkt) == 41 and C.hmac.compare_digest(pkt[9:], st["expect"]):
                del self.pending[cid]
                c = self.conns[cid] = Connection(False, cid, addr, *st["keys"])
                c.established, c.last_rx = True, now
                c.control.append(W.F_PING)             # confirms the handshake
        elif kind == W.DATA and cid in self.conns:
            self.conns[cid].receive(pkt, addr, now)

    def _client_hello(self, cid, msg, addr, now):
        try:
            ver, clen = struct.unpack_from("!BH", msg)
            i = 3 + clen
            cookie, rnd = msg[3:i], msg[i:i + 32]
            share = msg[i + 32:i + 32 + C.EK_LEN + C.X_LEN]
            j = i + 32 + len(share)
            alpn = msg[j + 1:j + 1 + msg[j]]
            if ver != W.VERSION or len(msg) < W.CH_PADDED or alpn != self.alpn:
                return
            if self.require_cookie:
                epoch = int(now // 30)
                if not any(C.hmac.compare_digest(cookie, self._cookie(addr, cid, rnd, e))
                           for e in (epoch, max(epoch - 1, 0))):
                    self.out.append((bytes([W.RETRY]) + cid
                                     + self._cookie(addr, cid, rnd, epoch), addr))
                    return                             # no state, no public-key work
            if len(self.pending) >= self.MAX_PENDING:
                return
            sshare, ss = C.server_kex(share)
        except (ValueError, IndexError, struct.error):
            return
        th1 = C.sha(msg, cid, sshare)
        k = _schedule(ss, th1)
        sig = self.identity.sign(C.sha(th1, self.identity.public()))
        th2 = C.sha(th1, sig)
        fin = C.mac(k["s fin"], th2)
        th3 = C.sha(th2, fin)
        sealed = C.Keys(k["s hs"]).seal(b"", 0, sig + fin)
        flight = list(W.fragment(W.SH, cid, sshare + sealed))
        self.pending[cid] = dict(
            addr=addr, sent=now, created=now, flight=flight,
            rx=len(msg), tx=sum(map(len, flight)), expect=C.mac(k["c fin"], th3),
            keys=(C.Keys(C.expand(k["master"], b"s ap", th3)),
                  C.Keys(C.expand(k["master"], b"c ap", th3))))
        self.out += [(p, addr) for p in flight]

    def poll(self, now):
        self.partial = {k: v for k, v in self.partial.items() if now - v[1] < 5}
        self.pending = {k: v for k, v in self.pending.items() if now - v["created"] < 10}
        out, self.out = self.out, []
        for cid, c in list(self.conns.items()):
            out += c.poll(now)
            if c.closed:
                del self.conns[cid]
        return out
