# (c) 2026 AAJLI Abdallah <ingenieur.aajli@gmail.com> - https://aajli.com - https://github.com/aajli-Abdallah
"""Wire formats. All integers are big-endian."""
import struct

# packet types (first byte)
CH, SH, CFIN, RETRY, DATA = 0x01, 0x02, 0x03, 0x04, 0x40
VERSION = 1
MAX_DGRAM = 1200
HS_HDR = struct.Struct("!B8sHHH")       # type, cid, total_len, offset, frag_len
HS_CHUNK = MAX_DGRAM - HS_HDR.size
CH_PADDED = 2 * HS_CHUNK                # buys a >=6.9 kB anti-amplification budget
MAX_HS_MSG = 8192

# frame types
PING, ACK, STREAM, MSG, MAX_DATA, PATH_CHALLENGE, PATH_RESPONSE, CLOSE = range(1, 9)
F_PING = bytes([PING])

def fragment(ptype, cid, msg):
    for off in range(0, len(msg), HS_CHUNK):
        part = msg[off:off + HS_CHUNK]
        yield HS_HDR.pack(ptype, cid, len(msg), off, len(part)) + part

class Reassembler:
    def __init__(self):
        self.parts, self.total = {}, None

    def add(self, pkt):
        if len(pkt) < HS_HDR.size:
            return None
        _, _, total, off, n = HS_HDR.unpack_from(pkt)
        body = pkt[HS_HDR.size:]
        if (total > MAX_HS_MSG or len(body) != n or off % HS_CHUNK
                or off + n > total or n != min(HS_CHUNK, total - off)):
            return None
        if self.total not in (None, total):
            return None
        self.total = total
        self.parts[off] = body
        if sum(map(len, self.parts.values())) < total:
            return None
        return b"".join(self.parts[k] for k in sorted(self.parts))

def f_ack(ranges, delay_us):
    out = struct.pack("!BIB", ACK, delay_us, len(ranges))
    return out + b"".join(struct.pack("!II", lo, hi) for lo, hi in ranges)

def f_stream(sid, off, data, fin):
    return struct.pack("!BIQBH", STREAM, sid, off, fin, len(data)) + data

def f_msg(mid, data):
    return struct.pack("!BIH", MSG, mid, len(data)) + data

def f_max_data(sid, limit):
    return struct.pack("!BIQ", MAX_DATA, sid, limit)

def parse_frames(b):
    """Yields (type, fields...). Raises ValueError on malformed input."""
    i, n = 0, len(b)

    def take(k):
        nonlocal i
        if i + k > n:
            raise ValueError("truncated frame")
        i += k
        return b[i - k:i]

    while i < n:
        t = take(1)[0]
        if t == PING:
            yield (t,)
        elif t == ACK:
            delay, cnt = struct.unpack("!IB", take(5))
            yield t, delay, [struct.unpack("!II", take(8)) for _ in range(cnt)]
        elif t == STREAM:
            sid, off, fin, ln = struct.unpack("!IQBH", take(15))
            yield t, sid, off, take(ln), bool(fin)
        elif t == MSG:
            mid, ln = struct.unpack("!IH", take(6))
            yield t, mid, take(ln)
        elif t == MAX_DATA:
            yield (t, *struct.unpack("!IQ", take(12)))
        elif t in (PATH_CHALLENGE, PATH_RESPONSE):
            yield t, take(8)
        elif t == CLOSE:
            yield t, struct.unpack("!H", take(2))[0]
        else:
            raise ValueError("unknown frame")
