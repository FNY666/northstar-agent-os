"""Secure envelope: pinned-key authenticated encryption for Hex reports/history.

Honest mapping of the requested scheme:
- end-to-end pinning -> key fingerprint pinned by caller, mismatch refuses
- header encryption -> metadata header encrypted with the payload, not plaintext
- 4096^3 matrix -> 68,719,476,736 entries is not storable; equivalent effect
  via key-derived keystream (HMAC-SHA256 counter mode), no giant table
- 1024 codebook -> key-derived 1024-entry codebook permutes plaintext bytes
  before the keystream; it is obfuscation layered under real AEAD-style
  encrypt-then-MAC, never the security boundary by itself
- architecture obfuscation -> not a security control; format carries no
  plaintext structure hints beyond a version byte
"""
import hashlib
import hmac
import json
import os
import struct

VERSION = 1


def key_fingerprint(key: bytes) -> str:
    return hashlib.sha256(b"hex-pin:" + key).hexdigest()


def _codebook(key: bytes):
    # 1024 entries: 4 rounds of key-derived byte substitution tables
    tables = []
    for r in range(4):
        seed = hmac.new(key, b"codebook" + bytes([r]), hashlib.sha256).digest()
        table = list(range(256))
        state = int.from_bytes(seed[:8], "big")
        for i in range(255, 0, -1):
            state = (state * 6364136223846793005 + 1442695040888963407) % (1 << 64)
            j = state % (i + 1)
            table[i], table[j] = table[j], table[i]
        tables.append(table)
    return tables  # 4*256 = 1024 entries


def _apply_codebook(data: bytes, tables, inverse=False) -> bytes:
    out = bytearray(data)
    rounds = range(3, -1, -1) if inverse else range(4)
    for r in rounds:
        table = tables[r]
        if inverse:
            inv = [0] * 256
            for i, v in enumerate(table):
                inv[v] = i
            table = inv
        out = bytearray(table[b] for b in out)
    return bytes(out)


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hmac.new(key, nonce + struct.pack(">Q", counter),
                        hashlib.sha256).digest()
        counter += 1
    return bytes(out[:length])


def seal(key: bytes, plaintext: bytes, header: dict, pinned_fingerprint: str) -> bytes:
    if not hmac.compare_digest(key_fingerprint(key), pinned_fingerprint):
        raise ValueError("pin mismatch: refusing to seal")
    nonce = os.urandom(16)
    header_bytes = json.dumps(header, sort_keys=True).encode()
    frame = struct.pack(">I", len(header_bytes)) + header_bytes + plaintext
    coded = _apply_codebook(frame, _codebook(key))
    stream = _keystream(key, nonce, len(coded))
    cipher = bytes(a ^ b for a, b in zip(coded, stream))
    tag = hmac.new(key, b"tag" + nonce + cipher, hashlib.sha256).digest()
    return bytes([VERSION]) + nonce + tag + cipher


def open_envelope(key: bytes, blob: bytes, pinned_fingerprint: str):
    if not hmac.compare_digest(key_fingerprint(key), pinned_fingerprint):
        raise ValueError("pin mismatch: refusing to open")
    if len(blob) < 1 + 16 + 32 or blob[0] != VERSION:
        raise ValueError("bad envelope")
    nonce, tag, cipher = blob[1:17], blob[17:49], blob[49:]
    expect = hmac.new(key, b"tag" + nonce + cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expect):
        raise ValueError("tampered envelope")
    stream = _keystream(key, nonce, len(cipher))
    coded = bytes(a ^ b for a, b in zip(cipher, stream))
    frame = _apply_codebook(coded, _codebook(key), inverse=True)
    header_len = struct.unpack(">I", frame[:4])[0]
    header = json.loads(frame[4:4 + header_len])
    return header, frame[4 + header_len:]


# --- v2 hardening ---
def derive_key(passphrase: bytes, salt: bytes) -> bytes:
    """scrypt KDF: memory-hard, slows offline guessing."""
    return hashlib.scrypt(passphrase, salt=salt, n=2**15, r=8, p=1, dklen=32, maxmem=64*1024*1024)


def _pad(data: bytes) -> bytes:
    bucket = 256
    while bucket < len(data) + 4:
        bucket *= 2
    return struct.pack(">I", len(data)) + data + os.urandom(bucket - len(data) - 4)


def _unpad(data: bytes) -> bytes:
    n = struct.unpack(">I", data[:4])[0]
    return data[4:4 + n]


def seal_v2(key: bytes, plaintext: bytes, header: dict, pinned_fingerprint: str) -> bytes:
    """Length-hiding padding + double wrap (inner and outer envelope)."""
    inner = seal(key, _pad(plaintext), header, pinned_fingerprint)
    outer_key = hmac.new(key, b"outer-wrap", hashlib.sha256).digest()
    return seal(outer_key, inner, {"wrap": 2}, key_fingerprint(outer_key))


def open_v2(key: bytes, blob: bytes, pinned_fingerprint: str):
    outer_key = hmac.new(key, b"outer-wrap", hashlib.sha256).digest()
    _, inner = open_envelope(outer_key, blob, key_fingerprint(outer_key))
    header, padded = open_envelope(key, inner, pinned_fingerprint)
    return header, _unpad(padded)


def rotate_key(old_key: bytes, new_key: bytes, blob: bytes) -> bytes:
    """Re-seal under a new key; old key no longer opens the result."""
    header, plain = open_v2(old_key, blob, key_fingerprint(old_key))
    return seal_v2(new_key, plain, header, key_fingerprint(new_key))


# --- v3 top-tier: ephemeral X25519 forward secrecy + HKDF + ChaCha20-Poly1305 ---
def _x25519(scalar: bytes, u: int = 9) -> bytes:
    p = 2**255 - 19
    k = bytearray(scalar)
    k[0] &= 248; k[31] &= 127; k[31] |= 64
    n = int.from_bytes(k, "little")
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in range(254, -1, -1):
        bit = (n >> t) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2; z2, z3 = z3, z2
        swap = bit
        a = (x2 + z2) % p; aa = a * a % p; b = (x2 - z2) % p; bb = b * b % p
        e = (aa - bb) % p; c = (x3 + z3) % p; d = (x3 - z3) % p
        da = d * a % p; cb = c * b % p
        x3 = (da + cb) ** 2 % p; z3 = x1 * (da - cb) ** 2 % p
        x2 = aa * bb % p; z2 = e * (aa + 121665 * e) % p
    if swap:
        x2, x3 = x3, x2; z2, z3 = z3, z2
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")


def _hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    out, block, i = bytearray(), b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha512).digest()
        out += block; i += 1
    return bytes(out[:length])


def _rotl(v, c):
    return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF


def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 7)


def _chacha20_block(key, counter, nonce):
    consts = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    state = consts + list(struct.unpack("<8I", key)) + [counter] + list(struct.unpack("<3I", nonce))
    work = state[:]
    for _ in range(10):
        _qr(work, 0, 4, 8, 12); _qr(work, 1, 5, 9, 13); _qr(work, 2, 6, 10, 14); _qr(work, 3, 7, 11, 15)
        _qr(work, 0, 5, 10, 15); _qr(work, 1, 6, 11, 12); _qr(work, 2, 7, 8, 13); _qr(work, 3, 4, 9, 14)
    return struct.pack("<16I", *[((a + b) & 0xFFFFFFFF) for a, b in zip(work, state)])


def _chacha20(key, nonce, data, counter=1):
    out = bytearray()
    for i in range(0, len(data), 64):
        block = _chacha20_block(key, counter, nonce); counter += 1
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], block))
    return bytes(out)


def _poly1305_mac(key32, msg):
    r = int.from_bytes(key32[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key32[16:], "little")
    p = (1 << 130) - 5; acc = 0
    for i in range(0, len(msg), 16):
        chunk = msg[i:i + 16]
        acc = ((acc + int.from_bytes(chunk, "little") + (1 << (8 * len(chunk)))) * r) % p
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")


def seal_v3(recipient_pub: bytes, plaintext: bytes, header: dict) -> bytes:
    """Forward-secret: fresh ephemeral X25519 per message; compromise of a
    later key does not decrypt past envelopes. ChaCha20-Poly1305 AEAD."""
    eph_priv = os.urandom(32)
    eph_pub = _x25519(eph_priv)
    shared = _x25519(eph_priv, int.from_bytes(recipient_pub, "little"))
    if shared == b"\x00" * 32:
        raise ValueError("bad shared secret")
    key = _hkdf(shared, eph_pub + recipient_pub, b"hex-envelope-v3")
    nonce = os.urandom(12)
    header_bytes = json.dumps(header, sort_keys=True).encode()
    frame = _pad(struct.pack(">I", len(header_bytes)) + header_bytes + plaintext)
    cipher = _chacha20(key, nonce, frame)
    poly_key = _chacha20_block(key, 0, nonce)[:32]
    tag = _poly1305_mac(poly_key, eph_pub + nonce + cipher)
    return b"\x03" + eph_pub + nonce + tag + cipher


def open_v3(recipient_priv: bytes, blob: bytes):
    if len(blob) < 1 + 32 + 12 + 16 or blob[0] != 3:
        raise ValueError("bad envelope v3")
    eph_pub, nonce, tag, cipher = blob[1:33], blob[33:45], blob[45:61], blob[61:]
    recipient_pub = _x25519(recipient_priv)
    shared = _x25519(recipient_priv, int.from_bytes(eph_pub, "little"))
    key = _hkdf(shared, eph_pub + recipient_pub, b"hex-envelope-v3")
    poly_key = _chacha20_block(key, 0, nonce)[:32]
    if not hmac.compare_digest(tag, _poly1305_mac(poly_key, eph_pub + nonce + cipher)):
        raise ValueError("tampered envelope v3")
    frame = _unpad(_chacha20(key, nonce, cipher))
    header_len = struct.unpack(">I", frame[:4])[0]
    return json.loads(frame[4:4 + header_len]), frame[4 + header_len:]


def new_identity():
    priv = os.urandom(32)
    return priv, _x25519(priv)


# --- v4: Shamir threshold sharing of the identity key (any 2 of 3) ---
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x; _GF_LOG[_x] = _i
    _x ^= (_x << 1)  # generator 3 for AES polynomial 0x11B
    if _x & 0x100:
        _x ^= 0x11B
    _x &= 0xFF
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a, b):
    return 0 if a == 0 or b == 0 else _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _gf_div(a, b):
    return 0 if a == 0 else _GF_EXP[(_GF_LOG[a] - _GF_LOG[b]) % 255]


def split_key(secret: bytes, threshold: int = 2, shares: int = 3):
    """One share alone reveals nothing; any `threshold` reconstruct."""
    coeffs = [os.urandom(len(secret)) for _ in range(threshold - 1)]
    out = []
    for x in range(1, shares + 1):
        y = bytearray()
        for i, byte in enumerate(secret):
            val, xpow = byte, 1
            for c in coeffs:
                xpow = _gf_mul(xpow, x)
                val ^= _gf_mul(c[i], xpow)
            y.append(val)
        out.append(bytes([x]) + bytes(y))
    return out


def reconstruct_key(shares) -> bytes:
    xs = [s[0] for s in shares]
    length = len(shares[0]) - 1
    secret = bytearray()
    for i in range(length):
        val = 0
        for j, share in enumerate(shares):
            num, den = 1, 1
            for m, xm in enumerate(xs):
                if m != j:
                    num = _gf_mul(num, xm)
                    den = _gf_mul(den, xs[j] ^ xm)
            val ^= _gf_mul(share[1 + i], _gf_div(num, den))
        secret.append(val)
    return bytes(secret)


# --- v5: Double Ratchet (Signal-style) - per-message keys, DH ratchet ---
class RatchetSession:
    """Each message gets a fresh key; chain advances one-way so a leaked
    current key cannot decrypt past messages. DH ratchet on reply heals
    after compromise (post-compromise security)."""

    def __init__(self, root_key: bytes, own_priv: bytes, peer_pub: bytes, initiator: bool = True):
        self.root = root_key
        self.own_priv, self.peer_pub = own_priv, peer_pub
        self.send_chain = self.recv_chain = None
        self.send_n = self.recv_n = 0
        self.skipped = {}
        self._dh_ratchet(peer_pub, sending=initiator)

    def _kdf_root(self, dh_out):
        material = _hkdf(dh_out, self.root, b"hex-ratchet-root", 64)
        self.root, chain = material[:32], material[32:]
        return chain

    def _dh_ratchet(self, peer_pub, sending):
        shared = _x25519(self.own_priv, int.from_bytes(peer_pub, "little"))
        chain = self._kdf_root(shared)
        if sending:
            self.send_chain, self.send_n = chain, 0
        else:
            self.recv_chain, self.recv_n = chain, 0

    @staticmethod
    def _step(chain):
        msg_key = hmac.new(chain, b"\x01", hashlib.sha256).digest()
        next_chain = hmac.new(chain, b"\x02", hashlib.sha256).digest()
        return msg_key, next_chain

    def encrypt(self, plaintext: bytes) -> bytes:
        if self.send_chain is None:
            self.own_priv = os.urandom(32)
            self._dh_ratchet(self.peer_pub, sending=True)
        msg_key, self.send_chain = self._step(self.send_chain)
        nonce = os.urandom(12)
        cipher = _chacha20(msg_key, nonce, _pad(plaintext))
        tag = _poly1305_mac(_chacha20_block(msg_key, 0, nonce)[:32], nonce + cipher)
        header = _x25519(self.own_priv) + struct.pack(">I", self.send_n)
        self.send_n += 1
        return header + nonce + tag + cipher

    def decrypt(self, blob: bytes) -> bytes:
        peer_pub, n = blob[:32], struct.unpack(">I", blob[32:36])[0]
        nonce, tag, cipher = blob[36:48], blob[48:64], blob[64:]
        if peer_pub != self.peer_pub:
            self.peer_pub = peer_pub
            self._dh_ratchet(peer_pub, sending=False)
            # heal: fresh own keypair for next sending chain
            self.own_priv = os.urandom(32)
            self._dh_ratchet(peer_pub, sending=True)
        if n < self.recv_n and n not in self.skipped:
            raise ValueError("replayed or old message key already erased")
        while self.recv_n < n:  # skip-ahead: stash keys for out-of-order
            skipped_key, self.recv_chain = self._step(self.recv_chain)
            self.skipped[self.recv_n] = skipped_key
            self.recv_n += 1
        if n in self.skipped:
            msg_key = self.skipped.pop(n)
        else:
            msg_key, self.recv_chain = self._step(self.recv_chain)
            self.recv_n += 1
        expect = _poly1305_mac(_chacha20_block(msg_key, 0, nonce)[:32], nonce + cipher)
        if not hmac.compare_digest(tag, expect):
            raise ValueError("tampered ratchet message")
        return _unpad(_chacha20(msg_key, nonce, cipher))


# --- combined: every layer stacked ---
def seal_combined(passphrase: bytes, recipient_pub: bytes, plaintext: bytes, header: dict):
    """Stack: scrypt KDF -> 1024 codebook + pinned encrypt-then-MAC (v1)
    -> length-hiding pad + double wrap (v2) -> ephemeral X25519 forward
    secrecy + HKDF + ChaCha20-Poly1305 (v3). Returns (salt, blob); the
    recipient identity key itself can be Shamir-split (v4) and sessions
    can run Double Ratchet (v5) inside."""
    salt = os.urandom(16)
    key = derive_key(passphrase, salt)
    layer1 = seal(key, plaintext, header, key_fingerprint(key))
    layer2 = seal_v2(key, layer1, {"layer": 2}, key_fingerprint(key))
    blob = seal_v3(recipient_pub, layer2, {"layer": 3})
    return salt, blob


def open_combined(passphrase: bytes, salt: bytes, recipient_priv: bytes, blob: bytes):
    _, layer2 = open_v3(recipient_priv, blob)
    key = derive_key(passphrase, salt)
    _, layer1 = open_v2(key, layer2, key_fingerprint(key))
    return open_envelope(key, layer1, key_fingerprint(key))
