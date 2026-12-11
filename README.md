# SealBox

Encrypt a file to someone's public key, or with a passphrase. X25519 key agreement + ChaCha20-Poly1305 authenticated encryption, implemented from RFC 7748 and RFC 8439.

Standard library only. Offline. No dependencies.

## Install

```bash
pip install git+https://github.com/deyman12/sealbox.git
```

## Usage

```bash
sealbox keygen
sealbox encrypt secret.pdf -o secret.pdf.sbx --to <recipient-public-key-base64>
sealbox decrypt secret.pdf.sbx -o secret.pdf --key <your-secret-key-base64>

# passphrase mode (no keys to manage)
sealbox encrypt notes.txt -o notes.txt.sbx
sealbox decrypt notes.txt.sbx -o notes.txt
```

## Notes

- The recipient mode is anonymous-sender: anyone with the public key can encrypt; only the secret key decrypts.
- Passphrase mode uses scrypt (n=32768) for key derivation.
- Tampering with any byte, including the header, fails authentication.
- This is a small, auditable, dependency-free tool. For very large files or multi-recipient workflows, age or GPG remain the mature choices.

## License

MIT
