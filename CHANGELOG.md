# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — 2026-12-07

First public release.

### Added

- **Inventory**: SSH private keys (including passphrase-protected ones, read
  without the passphrase), SSH public keys, `known_hosts`, X.509 certificates,
  CA bundles, and GPG keyrings.
- **Classification**: risk and post-quantum readiness per asset, with a
  weighted readiness score that cannot be hidden by a large volume of
  healthy keys.
- **Output formats**: terminal table, JSON, Markdown, SARIF 2.1.0, and an SVG
  readiness badge.
- **CI gate**: `--fail-on <level>` with distinct exit codes for "findings" (1)
  and "nothing was scanned" (2).
- **Migration plan**: `keyledger fix` prints reviewable commands; nothing is
  executed.
- **Transport check**: reports whether the local SSH client can actually
  negotiate a hybrid key exchange, read from the effective config rather than
  the build's capability list.
- **Owned/inherited scope**: certificates from system trust stores are listed
  but excluded from the readiness score, because you cannot rotate them.
- **Zero runtime dependencies**: DER, X.509, and the OpenSSH wire format are
  parsed directly from the standard library.
- **Enforced security guarantees**: tests fail the build if a network import,
  a dynamic-execution call, an unbounded subprocess, or a runtime dependency
  ever appears.

### Known limitations

- `.p12`, `.pfx`, and `.jks` keystores are reported as skipped, not parsed.
- Certificate chains are not validated; the tool reads metadata only.
- NIST post-quantum algorithms are recognised but rarely encountered in the
  wild — no mainstream CA issues ML-DSA certificates yet.

[0.1.0]: https://github.com/keyledger/keyledger/releases/tag/v0.1.0