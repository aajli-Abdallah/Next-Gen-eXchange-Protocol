# (c) 2026 AAJLI Abdallah <ingenieur.aajli@gmail.com> - https://aajli.com - https://github.com/aajli-Abdallah
"""aioquic adapters exposing the same poll/receive API as the NXP endpoints."""
import datetime, ssl
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic import events
from aioquic.buffer import Buffer
from aioquic.quic.packet import pull_quic_header
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from nxp.sim import Net, CADDR, SADDR

KEY = ec.generate_private_key(ec.SECP256R1())
NAME = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "nxp.test")])
NOW = datetime.datetime.now(datetime.timezone.utc)
CERT = (x509.CertificateBuilder().subject_name(NAME).issuer_name(NAME)
        .public_key(KEY.public_key()).serial_number(1)
        .not_valid_before(NOW - datetime.timedelta(days=1))
        .not_valid_after(NOW + datetime.timedelta(days=1)).sign(KEY, hashes.SHA256()))

def config(client):
    c = QuicConfiguration(is_client=client, alpn_protocols=["bench"],
                          max_datagram_size=1200, congestion_control_algorithm="reno",
                          max_data=16 << 20, max_stream_data=256 * 1024)
    if client:
        c.verify_mode = ssl.CERT_NONE
    else:
        c.certificate, c.private_key = CERT, KEY
    return c

class Endpoint:
    def __init__(self, client):
        self.client, self.q = client, None
        self.connected, self.received, self.done = False, 0, False
        if client:
            self.q = QuicConnection(configuration=config(True))
            self.q.connect(SADDR, now=0.0)

    def receive(self, data, addr, now):
        if self.q is None:
            h = pull_quic_header(Buffer(data=data), host_cid_length=8)
            self.q = QuicConnection(configuration=config(False),
                                    original_destination_connection_id=h.destination_cid)
        self.q.receive_datagram(data, addr, now)
        self._events()

    def _events(self):
        while (e := self.q.next_event()) is not None:
            if isinstance(e, events.HandshakeCompleted):
                self.connected = True
            elif isinstance(e, events.StreamDataReceived):
                self.received += len(e.data)
                self.done = self.done or e.end_stream

    def poll(self, now):
        if self.q is None:
            return []
        t = self.q.get_timer()
        if t is not None and now >= t:
            self.q.handle_timer(now)
        self._events()
        return self.q.datagrams_to_send(now)

def quic_pair(**kw):
    return Net(Endpoint(True), Endpoint(False), **kw)
