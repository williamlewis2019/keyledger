# KeyLedger

[![PyPI](https://img.shields.io/pypi/v/keyledger.svg)](https://pypi.org/project/keyledger/)
[![Python](https://img.shields.io/pypi/pyversions/keyledger.svg)](https://pypi.org/project/keyledger/)
[![CI](https://github.com/williamlewis2019/keyledger/actions/workflows/ci.yml/badge.svg)](https://github.com/williamlewis2019/keyledger/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Find out which of your keys and certificates will be broken by a quantum computer — and which to replace first.**

```console
$ keyledger

KeyLedger  v0.1.2  7 assets  13 files  readiness 50%

  RISK      SCOPE     ALGORITHM     BITS  EXPIRES  ASSET
  HIGH      owned     ECDSA P-256   256   -        ~/.ssh/known_hosts [111.91.17.248]
            Quantum-vulnerable; NIST IR 8547 deprecates it from 2030
  MEDIUM    owned     Ed25519       256   -        ~/.ssh/alma_sg  +1 more
            EdDSA is quantum-vulnerable but has no known classical weakness
  MEDIUM    owned     Ed25519       256   -        ~/.ssh/known_hosts [192.168.68.97]  +1 more
  MEDIUM    owned     Ed25519       256   -        ~/.ssh/known_hosts [111.91.17.248]  +1 more
  MEDIUM    owned     RSA           3072  -        ~/.ssh/known_hosts [111.91.17.248]
            Larger RSA is still broken by Shor's algorithm; size buys no quantum safety
  MEDIUM    owned     Ed25519       256   -        ~/.ssh/known_hosts [[172.241.7.149]:25202]
            EdDSA is quantum-vulnerable but has no known classical weakness
  MEDIUM    owned     Ed25519       256   -        ~/.ssh/vps_huawei_sg  +1 more

  1 high  ·  6 medium

  transport  hybrid KEX available  mlkem768x25519-sha256
  OpenSSH_10.5p1, OpenSSL 3.5.9 29 Sep 2026

  note: gpg keyring contains no public keys
```

---

## Why this exists

Every key you own — SSH, GPG, TLS — is built on RSA, ECDSA, or Ed25519. All three fall to Shor's algorithm. The published timelines are:

- **2030** — NIST IR 8547 deprecates classical public-key algorithms; CNSA 2.0 deadline for new national-security systems
- **2033** — CNSA 2.0 deadline for every national-security system
- **2035** — NIST IR 8547 disallows classical public-key algorithms

**Where these dates come from.** Only documented milestones are listed, and each one names its source:

| Date | Source |
| --- | --- |
| 2030 / 2035 | [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd), *Transition to Post-Quantum Cryptography Standards* |
| 2030 / 2033 | NSA CNSA 2.0 |

There is no published date for a browser dropping ECDSA P-256 certificate authorities. The Chromium post-quantum authentication roadmap describes its final stage as "far-future" and gives no year, so KeyLedger does not invent one. If a date is not in a source document, it is not in this tool.

Meanwhile the tools that exist scan *external* TLS endpoints. [arewepostquantum.com](https://arewepostquantum.com) has already swept tens of thousands of public hosts for free. Nobody tells you what is on **your own machine**, in **your own keyring**, behind **your own firewall** — and that is exactly the part you have to migrate yourself.

KeyLedger reads the public half of every key it can find, grades it, and tells you what to do first. It never decrypts anything, never uploads anything, and never changes anything.

## Install

```console
pipx install keyledger
```

Or from source, with no dependencies at all:

```console
git clone https://github.com/williamlewis2019/keyledger
cd keyledger
python -m keyledger
```

Requires Python 3.10+. **Zero runtime dependencies** — deliberate. A tool that opens your private key files should not drag in a dependency tree.

## Usage

```console
keyledger                                    # scan ~/.ssh and ~/.gnupg
keyledger scan /srv/keys /etc/ssl/certs      # scan specific paths
keyledger scan --json                        # machine-readable
keyledger scan --markdown -o report.md       # a report you can send to someone
keyledger scan --sarif -o keyledger.sarif    # upload to GitHub code scanning
keyledger scan --badge -o badge.svg          # readiness badge for your README
keyledger scan --fail-on high                # CI gate: exit 1 on high or worse
keyledger scan . --exclude vendor --exclude '*.pem'   # skip paths
keyledger fix                                # print the migration commands
keyledger deadlines                          # the dates, in one place
```

### What gets scanned

| Kind | Detected by | What is read |
| --- | --- | --- |
| SSH private keys | `openssh-key-v1` / PKCS#1 / PKCS#8 | Algorithm and size **from the public half** — works on passphrase-protected keys |
| SSH public keys | `id_*.pub`, `authorized_keys` | Algorithm, size, comment |
| known_hosts | `known_hosts`, `known_hosts.old` | Pinned host key algorithms, per host |
| X.509 certificates | `.crt`, `.pem`, `.cer`, `.der` | Subject, issuer, validity, key algorithm, signature algorithm, CA flag |
| CA bundles | multi-certificate PEM | One line per bundle, worst finding wins |
| GPG keys | `gpg --with-colons --list-keys` | Primary and subkey algorithms |

Unsupported containers (`.p12`, `.pfx`, `.jks`) are reported as skipped rather than silently ignored.

### Reading encrypted keys without the passphrase

An `openssh-key-v1` file stores its **public** half in the clear even when the private half is encrypted with bcrypt. KeyLedger reads the container header, notes the cipher and KDF rounds, and takes the public blob. No passphrase is ever requested or stored:

```console
$ keyledger scan ~/.ssh
  MEDIUM    Ed25519       256   -        ~/.ssh/id_ed25519
            EdDSA is quantum-vulnerable but has no known classical weakness
```

**Verify it yourself.** A passphrase-protected key identifies itself even though `ssh-keygen` refuses to open it:

```console
$ ssh-keygen -q -t ed25519 -N 'a passphrase' -f /tmp/demo_key
$ ssh-keygen -y -P '' -f /tmp/demo_key
Load key "/tmp/demo_key": incorrect passphrase supplied to decrypt private key   # exit 255

$ keyledger scan /tmp --json --no-transport | grep fingerprint
"SHA256:wOoHSalrfCNDxR9ImzteBJDj+PT++M3H0ZOzTk/q65A"

$ ssh-keygen -y -P 'a passphrase' -f /tmp/demo_key > /tmp/real.pub
$ ssh-keygen -l -f /tmp/real.pub
256 SHA256:wOoHSalrfCNDxR9ImzteBJDj+PT++M3H0ZOzTk/q65A                                # identical
```

The fingerprints match because the public half was never encrypted. This is not a vulnerability — it is documented in `PROTOCOL.key` and has been the format's behaviour since OpenSSH 6.5. It does mean an encrypted key still names itself, which is why an inventory tool can run on a production host without holding a secret, and why `chmod 600` matters for identity as well as secrecy.

## The scoring model

`ready` is reserved for NIST post-quantum algorithms — **ML-KEM** (FIPS 203), **ML-DSA** (FIPS 204), **SLH-DSA** (FIPS 205). Everything else is `vulnerable`, including Ed25519. Saying "Ed25519 is fine" because it has no classical weakness is the most common mistake in this space; it is exactly as broken by Shor's algorithm as RSA.

| Risk | Applies to |
| --- | --- |
| **critical** | RSA < 2048, DSA, ECDSA P-192/P-224, MD5/SHA-1 signatures |
| **high** | RSA-2048, ECDSA P-256 (deprecated 2030, disallowed 2035 under NIST IR 8547) |
| **medium** | RSA ≥ 3072, ECDSA P-384/P-521, Ed25519, X25519 |
| **none** | ML-KEM, ML-DSA, SLH-DSA |
| **unknown** | An algorithm this version does not recognise |

Readiness is the mean across all assets, **capped by the worst one**:

| Worst finding | Score ceiling |
| --- | --- |
| critical | 25% |
| high | 50% |
| medium | 75% |
| low | 95% |

The cap matters. Without it, one RSA-1024 next to ninety-nine post-quantum
keys averages out to 99% — a score that says "nearly done" while the one key
that must be rotated today is still there. A single critical finding cannot
be diluted by volume.

### Owned vs inherited

A machine's CA bundle holds 120+ root certificates you did not issue and cannot
rotate. If those counted against your score, every machine on earth would
report 0% and the number would tell you nothing.

So assets under system trust-store directories (`/etc/ssl/certs`,
`site-packages`, `node_modules`, the JDK `cacerts`, the NSS database) are
marked **`inherited`** and excluded from the readiness score. They are still
listed — you should know that your trust store contains SHA-1 roots — but
`keyledger fix` will not tell you to reissue a root CA you do not own.

```console
$ keyledger scan ./ssl/certs

KeyLedger  v0.1.2  1 assets  1 files  readiness 100%

  RISK      SCOPE      ALGORITHM  BITS  EXPIRES     ASSET
  CRITICAL  inherited  RSA        2048  2027-12-07  ./ssl/certs/ca-certificates.crt
            SHA-1 signatures are rejected by every major trust store; CA certificate (signing authority)

  1 critical
  1 inherited asset(s) excluded from the readiness score
```

*Real output from a SHA-1 self-signed certificate built with `openssl req -x509 -sha1`; the directory prefix is shortened for readability.*

Read that as: *your* migration is on track; the upstream trust store is not
your problem to fix.

**This is a prioritisation tool, not an audit opinion.** It does not verify certificate chains, does not check revocation, and is not a compliance certificate.

## CI

```yaml
- name: Post-quantum readiness gate
  run: |
    pipx install keyledger
    keyledger scan --fail-on high
```

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` nothing was scanned. The `2` exists because a gate that passes because the path was wrong is worse than no gate.

For GitHub code scanning:

```yaml
- run: keyledger scan --sarif -o keyledger.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: keyledger.sarif
```

## What it does not do

- **It does not decrypt anything.** No passphrase is requested, and the encrypted section of a private key is never touched.
- **It does not upload anything.** No telemetry, no phone-home, no "anonymous usage statistics". Run it with the network cable pulled out; it behaves identically.
- **It does not change anything.** `keyledger fix` prints commands for you to review and run yourself.
- **It does not verify signatures.** Chain validation is a different job with a different failure mode.

## Development

```console
python -m unittest discover -s tests -v
```

The tests cross-check every parse against OpenSSL and `ssh-keygen` rather than against themselves. If OpenSSL says a certificate is 2048-bit RSA, KeyLedger has to say the same thing.

## License

MIT. The scanner stays free. If your team needs a dashboard, per-team inventory history, or a signed compliance report, that is the paid tier — [tell me what you need](https://github.com/williamlewis2019/keyledger/issues).

---

*KeyLedger reads your keys. It never keeps them.*