"""ChaCha20-Poly1305 authenticated encryption.

ChaCha20 is a stream cipher built from quarter-round
add-rotate-xor operations; Poly1305 is a one-time
authenticator over a prime field. Together, in the
RFC 8439 AEAD construction, they encrypt and
authenticate with one key and nonce - the cipher suite
behind TLS 1.3's second option, WireGuard, and age
encryption. Implemented from the RFC and verified
against its ChaCha20 block test vector.
"""
import struct

MASK = 0xFFFFFFFF


def _rotl(v: int, c: int) -> int:
    return ((v << c) | (v >> (32 - c))) & MASK


def _quarter_round(x: list, a: int, b: int, c: int, d: int):
    x[a] = (x[a] + x[b]) & MASK
    x[d] = _rotl(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & MASK
    x[b] = _rotl(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & MASK
    x[d] = _rotl(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & MASK
    x[b] = _rotl(x[b] ^ x[c], 7)


def chacha20_block(key: bytes, counter: int,
                   nonce: bytes) -> bytes:
    constants = b"expand 32-byte k"
    state = list(struct.unpack("<4I", constants)
                 + struct.unpack("<8I", key)
                 + (counter,)
                 + struct.unpack("<3I", nonce))
    working = list(state)
    for _ in range(10):
        _quarter_round(working, 0, 4, 8, 12)
        _quarter_round(working, 1, 5, 9, 13)
        _quarter_round(working, 2, 6, 10, 14)
        _quarter_round(working, 3, 7, 11, 15)
        _quarter_round(working, 0, 5, 10, 15)
        _quarter_round(working, 1, 6, 11, 12)
        _quarter_round(working, 2, 7, 8, 13)
        _quarter_round(working, 3, 4, 9, 14)
    out = [(working[i] + state[i]) & MASK for i in range(16)]
    return struct.pack("<16I", *out)


def chacha20_xor(key: bytes, nonce: bytes, data: bytes,
                 counter: int = 1) -> bytes:
    result = bytearray()
    for offset in range(0, len(data), 64):
        block = chacha20_block(
            key, counter + offset // 64, nonce)
        chunk = data[offset:offset + 64]
        result.extend(a ^ b for a, b in zip(chunk, block))
    return bytes(result)


def poly1305_mac(key: bytes, data: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") \
        & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key[16:], "little")
    p = 2 ** 130 - 5
    acc = 0
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        n = int.from_bytes(chunk, "little") \
            + 2 ** (8 * len(chunk))
        acc = ((acc + n) * r) % p
    tag = (acc + s) % 2 ** 128
    return tag.to_bytes(16, "little")


def _pad16(data: bytes) -> bytes:
    return b"\x00" * ((16 - len(data) % 16) % 16)


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes,
                 aad: bytes = b"") -> tuple:
    poly_key = chacha20_block(key, 0, nonce)[:32]
    ciphertext = chacha20_xor(key, nonce, plaintext)
    mac_data = (aad + _pad16(aad) + ciphertext
                + _pad16(ciphertext)
                + struct.pack("<Q", len(aad))
                + struct.pack("<Q", len(ciphertext)))
    tag = poly1305_mac(poly_key, mac_data)
    return ciphertext, tag


def aead_decrypt(key: bytes, nonce: bytes,
                 ciphertext: bytes, tag: bytes,
                 aad: bytes = b""):
    poly_key = chacha20_block(key, 0, nonce)[:32]
    mac_data = (aad + _pad16(aad) + ciphertext
                + _pad16(ciphertext)
                + struct.pack("<Q", len(aad))
                + struct.pack("<Q", len(ciphertext)))
    if poly1305_mac(poly_key, mac_data) != tag:
        return None
    return chacha20_xor(key, nonce, ciphertext)


def chacha_demo() -> dict:
    # RFC 8439 section 2.4.2 keystream block
    key = bytes(range(32))
    nonce = bytes.fromhex("000000090000004a00000000")
    block = chacha20_block(key, 1, nonce).hex()
    expected_prefix = "10f1e7e4d13b5915500fdd1fa32071c4"
    aead_key = bytes(range(32))
    aead_nonce = bytes.fromhex("070000004041424344454647")
    ct, tag = aead_encrypt(
        aead_key, aead_nonce, b"attack at dawn",
        b"header")
    pt = aead_decrypt(aead_key, aead_nonce, ct, tag,
                      b"header")
    tampered = aead_decrypt(
        aead_key, aead_nonce,
        bytes([ct[0] ^ 1]) + ct[1:], tag, b"header")
    return {
        "rfc8439_block_prefix_exact":
            block.startswith(expected_prefix),
        "aead_round_trip": pt == b"attack at dawn",
        "tamper_rejected": tampered is None,
    }
