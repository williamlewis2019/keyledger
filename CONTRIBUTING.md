# Contributing to KeyLedger

Thanks for looking. This is a small tool with a narrow job, and the bar for
changes is "does it make the inventory more correct or more useful".

## The one rule

**KeyLedger must never make a claim it cannot back up with bytes.**

If the tool says a key is RSA-2048, that number came from parsing the modulus.
If it cannot parse something, it says `unknown` — it does not guess, and it
does not silently skip. A missing finding is a lie; an `unknown` is honest.

## Getting set up

```console
git clone https://github.com/williamlewis2019/keyledger
cd keyledger
python -m unittest discover -s tests -v
```

There is nothing to install. The package has no runtime dependencies and that
is a design constraint, not an oversight: every dependency added to a tool that
reads private key files is another thing users have to trust.

## Before you open a pull request

```console
python -m unittest discover -s tests -v
python -m ruff check keyledger tests
python -m keyledger scan . --no-transport
```

All three must be clean.

## Testing philosophy

**Cross-check against an oracle, not against yourself.**

A parser that agrees with its own output proves nothing. The test suite
compares every result against an independent implementation:

- X.509 → `openssl x509 -text`
- SSH fingerprints → `ssh-keygen -l`
- Key sizes → the `Public-Key: (N bit)` line OpenSSL prints

If you add parsing for a new format, add a test that would fail if your parser
and OpenSSL disagreed. `tests/test_x509.py::test_agrees_with_openssl` is the
pattern to copy.

Fixtures must be public test certificates with **no private keys**. Generate
them with OpenSSL, commit only the `.crt` files.

## What needs work

Good first issues, roughly in order of value:

1. **PKCS#12 / `.pfx` support** — currently reported as skipped. Needs a
   minimal ASN.1 PKCS#12 reader (no OpenSSL subprocess; see "no dependencies").
2. **`ssh -G` parsing on Windows** — the effective-config path is only
   exercised on Linux and macOS in CI.
3. **NSS / Firefox cert9.db** — a SQLite file; needs a reader that does not
   pull in `sqlite3` on every import.
4. **Expiry-aware risk** — a certificate expiring in 30 days is a different
   problem from one expiring in 2035, and the score does not know that yet.
5. **Machine-readable policy file** — let teams define their own thresholds
   instead of the built-in table.

## Things that will be rejected

- **A dependency.** Unless it is stdlib, the answer is probably no.
- **Telemetry of any kind.** Not even opt-in, not even anonymous.
- **Auto-remediation.** `keyledger fix` prints commands. It will never run
  them. Rotating a production key without a human reading the plan first is
  how outages happen.
- **Guessing.** Returning `medium` for an unrecognised algorithm is a guess.
  Return `unknown`.
- **Cheerful wording about a bad score.** If the inventory is bad, say so.

## Code style

- `%`-formatting in error messages is fine and preferred; f-strings are fine
  elsewhere.
- Type hints on public functions.
- Comments explain *why*, not *what*. `# skip the gpg keyring binary; the
  subprocess already covered it` is a good comment. `# loop over files` is not.

## Reporting a security issue

Do not open a public issue. See [SECURITY.md](SECURITY.md).

## License

Contributions are accepted under the MIT license.