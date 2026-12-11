"""X25519 and Noise-style handshakes.

X25519 is Diffie-Hellman on Curve25519: clamp a scalar,
run the Montgomery ladder, and two parties derive the
same shared secret from each other's public keys
without ever transmitting it. The Noise protocol
framework builds handshakes from such DH operations -
mixing ephemeral and static keys through HKDF so the
session keys authenticate both parties and give forward
secrecy. Lightning's BOLT 8 transport is Noise_XK.
Implemented from RFC 7748, verified against its test
vector, with a Noise-style key schedule on top.
"""
import hashlib
import hmac as hmac_mod

P = 2 ** 255 - 19
A24 = 121665


def _decode_u(data: bytes) -> int:
    return int.from_bytes(data, "little") & (2 ** 255 - 1)


def _decode_scalar(data: bytes) -> int:
    k = bytearray(data)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return int.from_bytes(k, "little")


def x25519(scalar_bytes: bytes, u_bytes: bytes) -> bytes:
    k = _decode_scalar(scalar_bytes)
    x1 = _decode_u(u_bytes)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        bit = (k >> t) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = bit
        a = (x2 + z2) % P
        aa = a * a % P
        b = (x2 - z2) % P
        bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = d * a % P
        cb = c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    result = x2 * pow(z2, P - 2, P) % P
    return result.to_bytes(32, "little")


BASE = (9).to_bytes(32, "little")


def hkdf(salt: bytes, ikm: bytes, info: bytes,
         length: int = 32) -> bytes:
    prk = hmac_mod.new(salt, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac_mod.new(
            prk, block + info + bytes([counter]),
            hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def noise_style_handshake() -> dict:
    """ee + es + se mixing, Noise XK shape: ephemeral-
    ephemeral for forward secrecy, static keys for
    authentication, HKDF chaining key throughout."""
    alice_static = hashlib.sha256(b"alice static").digest()
    bob_static = hashlib.sha256(b"bob static").digest()
    alice_eph = hashlib.sha256(b"alice eph").digest()
    bob_eph = hashlib.sha256(b"bob eph").digest()
    a_s_pub = x25519(alice_static, BASE)
    b_s_pub = x25519(bob_static, BASE)
    a_e_pub = x25519(alice_eph, BASE)
    b_e_pub = x25519(bob_eph, BASE)

    def derive(secrets):
        ck = hashlib.sha256(b"Noise_XK").digest()
        for label, secret in secrets:
            ck = hkdf(ck, secret, label)
        return hkdf(ck, b"", b"session")

    # initiator mixes ee, es, se; responder computes the
    # same three DH values from the other side
    alice_key = derive([
        (b"ee", x25519(alice_eph, b_e_pub)),
        (b"es", x25519(alice_eph, b_s_pub)),
        (b"se", x25519(alice_static, b_e_pub)),
    ])
    bob_key = derive([
        (b"ee", x25519(bob_eph, a_e_pub)),
        (b"es", x25519(bob_static, a_e_pub)),
        (b"se", x25519(bob_eph, a_s_pub)),
    ])
    return {"keys_match": alice_key == bob_key,
            "session_key": alice_key.hex()[:16]}


def x25519_demo() -> dict:
    # RFC 7748 section 6.1: Alice's key pair
    alice_priv = bytes.fromhex(
        "77076d0a7318a57d3c16c17251b26645"
        "df4c2f87ebc0992ab177fba51db92c2a")
    alice_pub = x25519(alice_priv, BASE).hex()
    handshake = noise_style_handshake()
    return {
        "alice_public_key": alice_pub,
        "rfc7748_vector_exact": alice_pub == (
            "8520f0098930a754748b7ddcb43ef75a"
            "0dbf3a0d26381af4eba4a98eaa9b4e6a"),
        "handshake_keys_match": handshake["keys_match"],
    }
