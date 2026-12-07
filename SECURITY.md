# Security Policy

## What KeyLedger touches

KeyLedger reads files that are frequently the most sensitive thing on a
machine: private keys, trust stores, and certificate inventories. The threat
model below is short on purpose.

### Guarantees

| Guarantee | How it is enforced |
| --- | --- |
| **No decryption** | Only the plaintext public half of a key is read. The encrypted private section of an `openssh-key-v1` file is skipped, not attempted. No passphrase is ever read, prompted for, or stored. |
| **No network access** | There is no `socket`, `urllib`, `requests`, or `http` import anywhere in the package. `grep -r "import urllib\\|import socket\\|import http"` should return nothing. |
| **No writes outside the output file** | The only filesystem writes are the `-o` target you name and nothing else. |
| **No command execution** | The only subprocess calls are `ssh -Q kex`, `ssh -G`, `ssh -V`, and `gpg --list-keys` — all read-only, all with a timeout. `keyledger fix` prints commands; it never runs them. |
| **No secrets in output** | Private key material is never included in any output format. Only algorithms, sizes, fingerprints, and metadata. |

### What is *not* a guarantee

- **The report is not a security audit.** It reports what algorithms are
  present. It does not verify chains, check revocation, or prove a key is
  safe to use.
- **The classification tables are opinions.** They are defensible opinions
  backed by published deadlines, but a compliance auditor's judgement
  supersedes them.
- **Memory is not wiped.** Python strings are immutable and this tool does not
  attempt to zero key material in memory. If your threat model includes an
  attacker with process memory access, this is the wrong tool.

## Reporting a vulnerability

Open a [private security advisory](https://github.com/williamlewis2019/keyledger/security/advisories/new)
rather than a public issue.

Please include:

- What the tool does that the Guarantees table above says it does not.
- The input that triggers it (redact real key material).
- The version (`keyledger --version`).

Expect an acknowledgement within 72 hours. This is a volunteer project; there
is no bug bounty, but credit will be given in the release notes unless you ask
otherwise.

## Supported versions

Only the latest release receives security fixes. There is no LTS branch for a
pre-1.0 project.
