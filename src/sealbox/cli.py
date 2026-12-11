"""SealBox CLI: keygen / encrypt / decrypt.

Format: magic b"SBX1" + mode byte.
- mode R (recipient): ephemeral X25519 public key (32),
  nonce (12), ciphertext, Poly1305 tag (16, appended).
- mode P (passphrase): scrypt salt (16), nonce (12),
  ciphertext, tag.
The AEAD associated data binds the header.
"""
import argparse
import base64
import getpass
import hashlib
import os
import sys

from sealbox._chacha import aead_decrypt, aead_encrypt
from sealbox._x25519 import hkdf, x25519

BASEPOINT = (9).to_bytes(32, "little")
MAGIC = b"SBX1"


def keygen():
    secret = os.urandom(32)
    public = x25519(secret, BASEPOINT)
    return secret, public


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def encrypt_recipient(plaintext: bytes,
                      recipient_public: bytes) -> bytes:
    eph_secret, eph_public = keygen()
    shared = x25519(eph_secret, recipient_public)
    if shared == b"\x00" * 32:
        raise ValueError("invalid recipient public key")
    key = hkdf(b"sealbox-v1", shared, b"file-key", 32)
    nonce = os.urandom(12)
    header = MAGIC + b"R" + eph_public + nonce
    ct, tag = aead_encrypt(key, nonce, plaintext, header)
    return header + ct + tag


def decrypt_recipient(blob: bytes, secret: bytes) -> bytes:
    header, rest = blob[:49], blob[49:]
    eph_public, nonce = header[5:37], header[37:49]
    shared = x25519(secret, eph_public)
    key = hkdf(b"sealbox-v1", shared, b"file-key", 32)
    result = aead_decrypt(key, nonce, rest[:-16],
                          rest[-16:], header)
    if result is None:
        raise ValueError("decryption failed: wrong key "
                         "or corrupted file")
    return result


def _passphrase_key(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(passphrase.encode(), salt=salt,
                          n=2 ** 15, r=8, p=1, dklen=32, maxmem=2 ** 26)


def encrypt_passphrase(plaintext: bytes,
                       passphrase: str) -> bytes:
    salt, nonce = os.urandom(16), os.urandom(12)
    key = _passphrase_key(passphrase, salt)
    header = MAGIC + b"P" + salt + nonce
    ct, tag = aead_encrypt(key, nonce, plaintext, header)
    return header + ct + tag


def decrypt_passphrase(blob: bytes,
                       passphrase: str) -> bytes:
    header, rest = blob[:33], blob[33:]
    salt, nonce = header[5:21], header[21:33]
    key = _passphrase_key(passphrase, salt)
    result = aead_decrypt(key, nonce, rest[:-16],
                          rest[-16:], header)
    if result is None:
        raise ValueError("decryption failed: wrong "
                         "passphrase or corrupted file")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(prog="sealbox")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen")
    enc = sub.add_parser("encrypt")
    enc.add_argument("input")
    enc.add_argument("-o", "--output", required=True)
    enc.add_argument("--to", help="recipient public key "
                                  "(base64); omit for "
                                  "passphrase mode")
    dec = sub.add_parser("decrypt")
    dec.add_argument("input")
    dec.add_argument("-o", "--output", required=True)
    dec.add_argument("--key", help="secret key (base64); "
                                   "omit for passphrase mode")
    args = parser.parse_args(argv)

    if args.cmd == "keygen":
        secret, public = keygen()
        print(f"secret key: {_b64(secret)}")
        print(f"public key: {_b64(public)}")
        print("Keep the secret key private. Share the "
              "public key freely.")
        return 0

    with open(args.input, "rb") as f:
        data = f.read()
    try:
        if args.cmd == "encrypt":
            if args.to:
                out = encrypt_recipient(
                    data, base64.b64decode(args.to))
            else:
                pw = getpass.getpass("Passphrase: ")
                if pw != getpass.getpass("Confirm: "):
                    print("passphrases do not match",
                          file=sys.stderr)
                    return 1
                out = encrypt_passphrase(data, pw)
        else:
            if not data.startswith(MAGIC):
                print("not a SealBox file", file=sys.stderr)
                return 1
            mode = data[4:5]
            if mode == b"R":
                key_b64 = args.key or getpass.getpass(
                    "Secret key (base64): ")
                out = decrypt_recipient(
                    data, base64.b64decode(key_b64))
            else:
                out = decrypt_passphrase(
                    data, getpass.getpass("Passphrase: "))
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    with open(args.output, "wb") as f:
        f.write(out)
    print(f"wrote {args.output} ({len(out)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
