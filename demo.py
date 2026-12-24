# (c) 2026 AAJLI Abdallah <ingenieur.aajli@gmail.com> - https://aajli.com - https://github.com/aajli-Abdallah
"""Real UDP sockets on loopback: python demo.py"""
import asyncio, hashlib, os, time
from nxp.crypto import Identity
from nxp.endpoint import Client, Server

class Driver(asyncio.DatagramProtocol):
    def __init__(self, ep):
        self.ep, self.transport = ep, None

    def connection_made(self, t):
        self.transport = t

    def datagram_received(self, data, addr):
        self.ep.receive(data, addr, time.monotonic())
        self.flush()

    def flush(self):
        for pkt, addr in self.ep.poll(time.monotonic()):
            self.transport.sendto(pkt, addr)

async def main():
    loop = asyncio.get_running_loop()
    ident = Identity()
    server = Server(ident, require_cookie=True)
    _, sd = await loop.create_datagram_endpoint(lambda: Driver(server), ("127.0.0.1", 0))
    saddr = sd.transport.get_extra_info("sockname")
    client = Client(saddr, ident.public())
    _, cd = await loop.create_datagram_endpoint(lambda: Driver(client), ("127.0.0.1", 0))
    payload, t0, hs, sent = os.urandom(4 << 20), time.monotonic(), None, False
    try:
        while time.monotonic() - t0 < 60:
            cd.flush(); sd.flush()
            if client.error:
                raise SystemExit(client.error)
            if client.conn and not sent:
                hs, sent = time.monotonic() - t0, True
                client.conn.send(0, payload, fin=True)
                client.conn.send_message(b"telemetry", time.monotonic(), ttl=0.5)
            c = next(iter(server.conns.values()), None)
            if c and 0 in c.streams and c.streams[0].complete:
                dt = time.monotonic() - t0 - hs
                ok = hashlib.sha256(c.streams[0].data).digest() == hashlib.sha256(payload).digest()
                print(f"handshake {hs*1000:.1f} ms (incl. cookie round trip)")
                print(f"4 MiB in {dt:.2f} s = {len(payload)*8/dt/1e6:.1f} Mbit/s, sha256 ok={ok}")
                print(f"messages={c.inbox} client stats={client.conn.stats}")
                return
            await asyncio.sleep(0.001)
        raise SystemExit("timeout")
    finally:
        cd.transport.close(); sd.transport.close()

asyncio.run(main())
