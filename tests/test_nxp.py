# (c) 2026 AAJLI Abdallah <ingenieur.aajli@gmail.com> - https://aajli.com - https://github.com/aajli-Abdallah
import os, unittest
from nxp import wire as W, crypto as C
from nxp.connection import CHUNK
from nxp.sim import pair, connected, server_conn, CADDR

def transfer(net, size, timeout=60):
    assert net.run(lambda: connected(net), timeout), "handshake failed"
    data, start = os.urandom(size), net.now
    net.client.conn.send(0, data, fin=True)
    sc = server_conn(net)
    assert net.run(lambda: 0 in sc.streams and sc.streams[0].complete, start + timeout)
    assert bytes(sc.streams[0].data) == data
    return net.now - start

class Protocol(unittest.TestCase):
    def test_handshake_is_one_rtt(self):
        net = pair(rtt=0.1)
        self.assertTrue(net.run(lambda: net.client.conn is not None))
        self.assertLess(net.now, 0.13)

    def test_cookie_adds_one_rtt(self):
        net = pair(rtt=0.1, require_cookie=True)
        self.assertTrue(net.run(lambda: net.client.conn is not None))
        self.assertTrue(0.2 <= net.now < 0.23)

    def test_transfer_under_loss_reorder_duplication(self):
        for loss in (0.01, 0.05, 0.15):
            with self.subTest(loss=loss):
                transfer(pair(loss=loss, jitter=0.01, dup=0.02, seed=7), 200_000)

    def test_flow_control_window_slides(self):
        transfer(pair(), 1_000_000)

    def test_wrong_server_identity_rejected(self):
        net = pair()
        net.client.pinned = C.Identity().public()
        net.run(lambda: net.client.error is not None, 2)
        self.assertEqual(net.client.error, "server identity verification failed")
        self.assertIsNone(net.client.conn)

    def test_retransmits_respect_amplification_limit(self):
        net = pair()
        hello = [p for p, _ in net.client.poll(0)]
        rx = tx = 0
        for i in range(50):                  # spoofed source replaying one fragment
            for p in (hello if i == 0 else hello[:1]):
                net.server.receive(p, CADDR, i * 0.25)
                rx += len(p)
            tx += sum(len(p) for p, _ in net.server.poll(i * 0.25))
            self.assertLessEqual(tx, 3 * rx)

    def test_tampered_server_flight_rejected(self):
        def flip(p):
            return p[:-1] + bytes([p[-1] ^ 1]) if p[0] == W.SH else p
        net = pair(tamper=flip)
        self.assertFalse(net.run(lambda: net.client.conn is not None, 3))

    def test_replay_and_forgery_ignored(self):
        net = pair()
        transfer(net, 5000)
        sc = server_conn(net)
        before, inbox = bytes(sc.streams[0].data), len(sc.inbox)
        for p in [p for p in net.log if p[0] == W.DATA]:
            sc.receive(p, CADDR, net.now)
        sc.receive(net.log[-1][:-1] + b"\0", ("6.6.6.6", 1), net.now)
        self.assertEqual((bytes(sc.streams[0].data), len(sc.inbox)), (before, inbox))
        self.assertEqual(sc.peer, CADDR)

    def test_migration_after_path_validation(self):
        net = pair()
        transfer(net, 5000)
        net.caddr = ("192.0.2.9", 6000)
        net.client.conn.send(4, b"after roaming", fin=True)
        sc = server_conn(net)
        self.assertTrue(net.run(lambda: sc.peer == net.caddr
                                and 4 in sc.streams and sc.streams[4].complete, net.now + 5))

    def test_deadline_message_expires(self):
        net = pair()
        net.run(lambda: connected(net))
        net.loss = 1.0
        c = net.client.conn
        c.send_message(b"stale frame", net.now, ttl=0.05)
        net.run(lambda: False, net.now + 1)
        net.loss = 0
        net.run(lambda: False, net.now + 3)
        self.assertEqual(server_conn(net).inbox, [])
        self.assertEqual(c.stats["expired_msgs"], 1)

    def test_largest_message_is_delivered(self):
        net = pair()
        net.run(lambda: connected(net))
        net.client.conn.send_message(bytes(CHUNK), net.now, ttl=1)
        self.assertTrue(net.run(lambda: server_conn(net).inbox, net.now + 1))

    def test_parsers_survive_garbage(self):
        net = pair()
        net.run(lambda: connected(net))
        for i in range(3000):
            junk = os.urandom(i % 200)
            for first in (b"\x01", b"\x02", b"\x03", b"\x04", b"\x40"):
                net.server.receive(first + junk, CADDR, net.now)
                net.client.receive(first + junk, CADDR, net.now)
            try:
                list(W.parse_frames(junk))
            except ValueError:
                pass
        transfer(net, 1000)

if __name__ == "__main__":
    unittest.main()
