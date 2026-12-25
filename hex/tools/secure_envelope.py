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
