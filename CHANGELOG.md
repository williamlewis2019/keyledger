# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.2] — 2026-12-07

Corrects broken links in the documentation. No code or API changes.

### Fixed

- **The README told readers to clone a repository that does not exist.**
  `git clone https://github.com/keyledger/keyledger` has never existed, so
  anyone installing from source failed on their very first command. The same
  dead path was in `CONTRIBUTING.md`, `SECURITY.md` and both SARIF URIs
  (`helpUri`, `informationUri`) — so every SARIF report the tool emitted
  shipped a help link that went nowhere.
- **Regression test** `tests/test_repo_links.py` fails if the dead path comes
  back. The dead URL survived three releases because nothing checked it.

## [0.1.1] — 2026-12-07

Corrects a factual error in the risk data. No API changes.

### Fixed

- **Removed a deadline the tool could not source.** 0.1.0 reported that
  ECDSA P-256 certificates carried "a published CA sunset in 2027-03" and
  listed `2027-03 — Chrome stops trusting ECDSA P-256 CA certificates`.
  That date does not appear in the Chromium post-quantum authentication
  roadmap: the roadmap's only year is its own publication date, and the stage
  that requires post-quantum TLS keys is described as "far-future" with no
  timeline. P-256 now cites NIST IR 8547 (deprecated 2030, disallowed 2035).
- **Deadline list restricted to published sources.** `keyledger deadlines`
  now lists only NIST IR 8547 and NSA CNSA 2.0, and the README names the
  source next to each date.
- **README sample output is generated from a real run** instead of being
  written by hand, so it can no longer drift from the tool.

A tool that tells you which key to rotate first cannot invent the date by which
you have to rotate it.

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

[0.1.0]: https://github.com/williamlewis2019/keyledger/releases/tag/v0.1.0
[0.1.1]: https://github.com/williamlewis2019/keyledger/releases/tag/v0.1.1
[0.1.2]: https://github.com/williamlewis2019/keyledger/releases/tag/v0.1.2
