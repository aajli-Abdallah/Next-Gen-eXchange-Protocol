# (c) 2026 AAJLI Abdallah <ingenieur.aajli@gmail.com> - https://aajli.com - https://github.com/aajli-Abdallah
"""Handshake and packet cryptography. RESEARCH CODE - not audited."""
import hashlib, hmac, os
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

LABEL = b"NXP/1.0 "
CONTEXT = LABEL + b"server auth"
ED_PUB, ED_SIG, DSA_SIG = 32, 64, 3309
EK_LEN, CT_LEN, X_LEN = 1184, 1088, 32

def sha(*parts):
    return hashlib.sha256(b"".join(parts)).digest()

def mac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()

def expand(secret, label, th, n=32):
    return HKDFExpand(hashes.SHA256(), n, LABEL + label + th).derive(secret)

class Identity:
    """Hybrid long-term server key: Ed25519 AND ML-DSA-65 must both verify."""
    def __init__(self):
        self.ed = ed25519.Ed25519PrivateKey.generate()
        self.dsa = mldsa.MLDSA65PrivateKey.generate()

    def public(self):
        return (self.ed.public_key().public_bytes_raw()
                + self.dsa.public_key().public_bytes_raw())

    def sign(self, th):
        return self.ed.sign(CONTEXT + th) + self.dsa.sign(CONTEXT + th)

def verify(pinned, th, sig):
    if len(sig) != ED_SIG + DSA_SIG:
        return False
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(pinned[:ED_PUB]).verify(
            sig[:ED_SIG], CONTEXT + th)
        mldsa.MLDSA65PublicKey.from_public_bytes(pinned[ED_PUB:]).verify(
            sig[ED_SIG:], CONTEXT + th)
        return True
    except (InvalidSignature, ValueError):
        return False

class ClientKex:
    def __init__(self):
        self.kem = mlkem.MLKEM768PrivateKey.generate()
        self.x = x25519.X25519PrivateKey.generate()
        self.share = (self.kem.public_key().public_bytes_raw()
                      + self.x.public_key().public_bytes_raw())

    def finish(self, server_share):
        ss = self.kem.decapsulate(server_share[:CT_LEN])
        peer = x25519.X25519PublicKey.from_public_bytes(server_share[CT_LEN:])
        return ss + self.x.exchange(peer)

def server_kex(client_share):
    ek = mlkem.MLKEM768PublicKey.from_public_bytes(client_share[:EK_LEN])
    ss, ct = ek.encapsulate()
    x = x25519.X25519PrivateKey.generate()
    peer = x25519.X25519PublicKey.from_public_bytes(client_share[EK_LEN:])
    return ct + x.public_key().public_bytes_raw(), ss + x.exchange(peer)

class Keys:
    """One direction: AES-256-GCM plus header protection for the packet number."""
    def __init__(self, secret):
        self.aead = AESGCM(expand(secret, b"key", b""))
        self.iv = expand(secret, b"iv", b"", 12)
        self.hp = Cipher(algorithms.AES(expand(secret, b"hp", b"")), modes.ECB())

    def _nonce(self, pn):
        return bytes(a ^ b for a, b in zip(self.iv, pn.to_bytes(12, "big")))

    def _mask(self, sample):
        return self.hp.encryptor().update(sample)[:4]

    def seal(self, header, pn, plain):
        """header excludes the packet number. Returns the full datagram."""
        pnb = pn.to_bytes(4, "big")
        ct = self.aead.encrypt(self._nonce(pn), plain, header + pnb)
        masked = bytes(a ^ b for a, b in zip(pnb, self._mask(ct[:16])))
        return header + masked + ct

    def open(self, pkt, hlen):
        """Returns (pn, plaintext) or None if the packet is not authentic."""
        ct = pkt[hlen + 4:]
        if len(ct) < 16:
            return None
        pnb = bytes(a ^ b for a, b in zip(pkt[hlen:hlen + 4], self._mask(ct[:16])))
        pn = int.from_bytes(pnb, "big")
        try:
            return pn, self.aead.decrypt(self._nonce(pn), ct, pkt[:hlen] + pnb)
        except InvalidTag:
            return None

def random(n=32):
    return os.urandom(n)
