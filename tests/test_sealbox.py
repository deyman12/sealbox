import sys
sys.path.insert(0, "src")
from sealbox.cli import (decrypt_passphrase,
                         decrypt_recipient,
                         encrypt_passphrase,
                         encrypt_recipient, keygen)


def test_recipient_round_trip():
    secret, public = keygen()
    blob = encrypt_recipient(b"hello sealbox", public)
    assert decrypt_recipient(blob, secret) == b"hello sealbox"


def test_wrong_key_rejected():
    _, public = keygen()
    other_secret, _ = keygen()
    blob = encrypt_recipient(b"secret", public)
    try:
        decrypt_recipient(blob, other_secret)
        assert False
    except ValueError:
        pass


def test_tamper_rejected():
    secret, public = keygen()
    blob = bytearray(encrypt_recipient(b"data", public))
    blob[-1] ^= 1
    try:
        decrypt_recipient(bytes(blob), secret)
        assert False
    except ValueError:
        pass


def test_passphrase_round_trip():
    blob = encrypt_passphrase(b"notes", "correct horse")
    assert decrypt_passphrase(blob, "correct horse") == b"notes"
    try:
        decrypt_passphrase(blob, "wrong")
        assert False
    except ValueError:
        pass


if __name__ == "__main__":
    import traceback
    failed = 0
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            try:
                _fn()
                print(f"PASS {_name}")
            except Exception:
                failed += 1
                traceback.print_exc()
    raise SystemExit(1 if failed else 0)
