# libpgpsplit

OpenPGP split decryption, verification, signing, and encryption in Rust, built on [rPGP](https://github.com/rpgp/rpgp). Splits secret-key operations (`keyed`) from untrusted payload parsing (`keyless`) so each half can run in its own isolated process.

## What it does

- **Process-ready split:** `keyed::unwrap` parses only PKESK packets to return a session key; `keyless::decrypt` takes no secret key and handles payload decryption, decompression, and signature verification.
- **Integrity and resource bounds:** refuses unauthenticated SED packets (EFAIL) before touching any key, releases plaintext only after MDC or AEAD checks pass, caps plaintext at 64 MiB, and limits nested compression depth.
- **Certificate and send checks:** enforces self-signatures, subkey bindings, expiry, revocation, and strong hashes; supports detached/inline signing, encryption to valid certificates, Ed25519 + Cv25519 key generation with revocation certificates, and key expiry renewal.

## Usage

```rust
use pgpsplit::{SecretKey, keyed, keyless};

// Keyed process: unwrap session key only
let session_key = keyed::unwrap(message, &[SecretKey { key: secret_key, passphrase: None }])?;

// Keyless process: decrypt and verify payload
let out = keyless::decrypt(message, &session_key, &certs)?;
let sig = keyless::verify_detached(signed_bytes, signature, &certs)?;
```

No `unsafe` code (`unsafe_code = "forbid"`) and no filesystem or network syscalls.

## Testing

```sh
tools/container.sh tools/gate.sh            # fmt, clippy, test, fuzz, audit
tools/container.sh tools/gate.sh test       # unit + corpus tests only
```

## Reference

See [`docs/reference.md`](docs/reference.md) for the full send/receive API, error/status discriminants, MPI repair notes, timing-advisory analysis, corpus coverage, and cargo-fuzz targets.

## Security and licence

Report security issues privately as described in [`SECURITY.md`](SECURITY.md). This repository is not accepting pull requests or issues at this time.

MIT ([`LICENSE`](LICENSE)). See [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).
