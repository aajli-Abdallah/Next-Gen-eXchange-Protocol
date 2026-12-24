# Cryptography & Formal Verification

This document details NXP v1.0.0's cryptographic construction and its symbolic security proof in Tamarin.

> **Research Disclaimer:** NXP v1.0.0 has **not** undergone an independent cryptographic audit. Do not use it to protect real or sensitive data.

---

## 1. Cryptographic Primitives (`nxp/crypto.py`)

NXP combines classical and post-quantum primitives in a hybrid design:

| Role | Classical | Post-Quantum | Combined Sizes |
| --- | --- | --- | --- |
| Long-term Server Identity | `Ed25519` | `ML-DSA-65` | `32 B + ML-DSA-65 pubkey`; signatures `64 + 3309 = 3373 B` |
| Ephemeral Key Exchange | `X25519` | `ML-KEM-768` | Client share `1184 + 32 = 1216 B`; server share `1088 + 32 = 1120 B` |
| Hash / MAC / KDF | `SHA-256`, `HMAC-SHA256`, `HKDF-Expand` | — | 32-byte outputs |
| AEAD | `AES-256-GCM` | — | 16-byte tag, 12-byte XOR'd nonce |
| Header Protection | `AES-256-ECB` | — | 4-byte packet-number mask from `ct[:16]` |

Both components of the identity **and** both components of the key exchange must be intact:
- `verify()` requires **both** `Ed25519` and `ML-DSA-65` signatures over `b"NXP/1.0 server auth" + sha(th1, server_pub)` to pass.
- Shared secret concatenation is `ss = mlkem_ss || x25519_ss`.

---

## 2. Transcript Hash & Key Schedule (`nxp/endpoint.py`)

```text
th1 = SHA-256(ClientHello || cid || server_share)
hs  = HMAC-SHA256(b"NXP/1.0 " || th1, ss)            # HKDF-Extract

s_hs   = HKDF-Expand(hs, b"NXP/1.0 s hs"   || th1, 32)
c_fin  = HKDF-Expand(hs, b"NXP/1.0 c fin"  || th1, 32)
s_fin  = HKDF-Expand(hs, b"NXP/1.0 s fin"  || th1, 32)
master = HKDF-Expand(hs, b"NXP/1.0 master" || th1, 32)

sig = Sign_Ed25519(ctx || SHA-256(th1 || server_pub))
   || Sign_MLDSA65(ctx || SHA-256(th1 || server_pub))
th2 = SHA-256(th1 || sig)
fin = HMAC-SHA256(s_fin, th2)
th3 = SHA-256(th2 || fin)

c_ap = HKDF-Expand(master, b"NXP/1.0 c ap" || th3, 32)
s_ap = HKDF-Expand(master, b"NXP/1.0 s ap" || th3, 32)
```

For each directional key secret (`s_hs`, `c_ap`, `s_ap`), `Keys` derives:
- `key = HKDF-Expand(secret, b"NXP/1.0 key", 32)`
- `iv  = HKDF-Expand(secret, b"NXP/1.0 iv", 12)`
- `hp  = HKDF-Expand(secret, b"NXP/1.0 hp", 32)`

### Nonce & Header Protection
- Packet number `pn` is a 32-bit big-endian integer.
- The 12-byte GCM nonce is `iv XOR pn.to_bytes(12, "big")`.
- The connection closes before `pn` can reach `2**32 - 1` to guarantee nonce uniqueness.
- The 4-byte packet number is masked with `AES-ECB(hp, ct[:16])[:4]`.
- Associated data (AAD) covers `header + unmasked_pnb`.

---

## 3. DoS & Amplification Defenses

- **Stateless Retry Cookie:** When `require_cookie=True`, `Server` responds with `RETRY` containing a 4-byte epoch (`int(now // 30)`) and 32-byte HMAC over `repr(addr) || cid || rnd || epoch`. Both `epoch` and `max(epoch - 1, 0)` are accepted, preventing epoch-0 underflow and allowing smooth 30-second rollover.
- **3x Anti-Amplification Limit:**
  - `ClientHello` is padded to `2370 B` (+30 B headers on wire = `2400 B`).
  - Initial `ServerHello` flight is ~`4601 B` (~`1.92x` amplification).
  - Subsequent resends only fire when `now - st["sent"] > 0.2` and `st["tx"] + size <= 3 * st["rx"]`.
- **Replay Window:** `Connection.receive()` maintains `self.seen` (pruned above 2,048 entries via `self.floor`) so replayed or duplicate packet numbers are dropped immediately.

---

## 4. Tamarin Symbolic Model (`formal/nxp_handshake.spthy`)

The Dolev-Yao model abstracts:
- `ML-KEM-768` as ideal public-key encryption of a fresh secret `~k`.
- `X25519` as ideal Diffie-Hellman (`gx^~y`).
- `Ed25519` and `ML-DSA-65` as two independent ideal signature keys.
- `Break_KEM` and `Break_DH` rules to simulate breaking a single component of a session.

### Recorded Verification Results (`results/tamarin_summary.txt`)

Analyzed with **Tamarin 1.12.0** in **45.48 s**:

| Lemma | Type | Result | Steps |
| --- | --- | --- | --- |
| `executable` | `exists-trace` | **verified** | 11 |
| `server_authentication` | `all-traces` | **verified** | 11 |
| `hybrid_secrecy_with_forward_secrecy` | `all-traces` | **verified** | 59 |
| `both_broken_attack` | `exists-trace` | **verified** | 21 |
| `client_authentication` | `all-traces` | **falsified** *(expected)* | 18 |

- `hybrid_secrecy_with_forward_secrecy` proves that the session key stays secret unless the server's long-term key was compromised **before** the session, **or** the adversary broke **both** the KEM and DH components.
- `both_broken_attack` is a sanity check confirming that breaking both components *does* yield an attack.
- `client_authentication` is intentionally falsified because v1.0.0 does not implement client authentication.
