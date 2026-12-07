---
title: Your encrypted SSH key still tells everyone who it is
published: false
tags: security, ssh, cryptography, python
cover_image: 
---

I spent a weekend building a tool to audit my SSH keys for post-quantum readiness, and the most useful thing I learned had nothing to do with quantum computers.

**A passphrase-protected SSH private key keeps its secret, but not its identity.**

That sounds like it should be false. It is not. Here is a ten-second demo.

## The demo

```bash
ssh-keygen -q -t ed25519 -N 'a passphrase' -f /tmp/demo_key

# Ask ssh-keygen for the public key, without the passphrase:
ssh-keygen -y -P '' -f /tmp/demo_key
# Load key "/tmp/demo_key": incorrect passphrase supplied to decrypt private key
# exit code 255
```

`ssh-keygen` refuses, correctly. Now a parser that only reads the container header:

```bash
keyledger scan /tmp --json | jq '.assets[0] | {algorithm, bits, fingerprint}'
```
```json
{
  "algorithm": "Ed25519",
  "bits": 256,
  "fingerprint": "SHA256:wOoHSalrfCNDxR9ImzteBJDj+PT++M3H0ZOzTk/q65A"
}
```

Same key, no passphrase. And it is not a guess — supply the passphrase and compare:

```bash
ssh-keygen -y -P 'a passphrase' -f /tmp/demo_key > /tmp/real.pub
ssh-keygen -l -f /tmp/real.pub
# 256 SHA256:wOoHSalrfCNDxR9ImzteBJDj+PT++M3H0ZOzTk/q65A
```

Identical fingerprint. The private key really does identify itself without being opened.

## Why

An OpenSSH private key file is not a bag of ciphertext. It is a container with a very specific layout:

```
"openssh-key-v1\0"
    string  ciphername      "aes256-ctr"
    string  kdfname         "bcrypt"
    string  kdfoptions      <salt + rounds>
    uint32  nkeys           1
    string  publickey[0]    <-- plaintext
    string  encrypted       <-- private half, plus padding
```

The public half sits **outside** the encrypted block. This is by design: the format needs it to name the key, and `ssh-keygen -y` has to work on unencrypted keys without special-casing them.

So reading the first few hundred bytes gives you the key type, the size, and the exact public key — hence the fingerprint. You never touch the ciphertext, the salt, or the bcrypt rounds.

## Is this a vulnerability?

No, and I want to be blunt about that, because this is exactly the kind of thing that gets posted as a "discovery" and then torn apart.

It is documented in `PROTOCOL.key` in the OpenSSH source. It has behaved this way since OpenSSH 6.5 (2014). Encrypting a private key protects the *private* half — the material you sign with — and that protection is fully intact.

What it does mean is more mundane, and more useful:

**1. An encrypted key is still a stable identifier.**
If you rotate a key because a host was compromised, the attacker can see which key was on that host without any passphrase, and match it to the same key on your other machines. Encryption does not give you anonymity.

**2. `chmod 600` protects identity, not just secrecy.**
The usual reason given is "so other users cannot read the private half". The other reason is that the fingerprint is a fingerprint — a stable label that tells anyone with read access which key lives here.

**3. Inventory tools can be safe.**
This is the reason I could build the tool at all. It reads the container header and stops. It never asks for a passphrase, never invokes bcrypt, never decrypts. If you are going to run a key audit across a fleet, that distinction matters more than anything else in the design.

## What the tool actually does

I wanted to know which of my own keys were affected by "harvest now, decrypt later", so I wrote KeyLedger:

```bash
pipx install keyledger
keyledger scan
```

```
KeyLedger  v0.1.0  7 assets  7 files  readiness 50%

  RISK      SCOPE     ALGORITHM     BITS  EXPIRES  ASSET
  HIGH      owned     ECDSA P-256   256   -        ~/.ssh/known_hosts [203.0.113.10]
            Quantum-vulnerable; NIST IR 8547 deprecates it from 2030
  MEDIUM    owned     Ed25519       256   -        ~/.ssh/id_ed25519  +1 more
            EdDSA is quantum-vulnerable but has no known classical weakness
```

(Sanitised: the host is in the documentation range, everything else is real output.)

It walks `~/.ssh`, `~/.gnupg` and the system certificate stores, reads the public half of everything it finds, and grades it against dates that a published document actually states: NIST IR 8547 (deprecation in 2030, disallowed in 2035) and NSA CNSA 2.0 (2030 and 2033).

A few design decisions, since they are the interesting part:

**Zero runtime dependencies.** Reading private keys felt like the wrong place to add a supply chain, so DER, X.509 and the OpenSSH wire format are parsed from the standard library. 3,200 lines, no `cryptography`, no `pyasn1`.

**`owned` vs `inherited`.** Certificates from the system trust store are listed but excluded from your score, because you cannot rotate a root CA. Counting them would give every machine on earth a readiness of roughly zero.

**The score is capped by your worst finding.** My first version averaged everything. One RSA-1024 next to ninety-nine ML-KEM keys scored 99% — a number that says "nearly done" while the one key you must rotate today is still sitting there. Now any critical finding caps the score at 25%. I only found this because I wrote the README claim first and then measured it.

**Exit code 2 when nothing was scanned.** A path that does not exist is an error, not a clean bill of health. An empty directory is a legitimate zero.

## A deadline I had to delete

When I first wrote this, the tool told users that ECDSA P-256 certificates had "a published CA sunset in 2027-03" — that Chrome would stop trusting P-256 CAs then.

It does not. I went to the Chromium post-quantum authentication roadmap (David Benjamin and Joe DeBlasio's document) and read the source rather than a summary: the only year anywhere in it is its own publication date, and the stage that would require post-quantum TLS keys is described as **"far-future"** with no timeline at all.

So the date came from somewhere else — chatter, a half-remembered headline — and I had shipped it into a tool whose entire job is telling people which key to rotate first. That is the worst kind of bug in a security tool: not a crash, just a confident number that nobody can check.

It is gone now. The only deadlines it reports are ones with a citable source, and the README lists the source next to each date. If you spot a date without one, that is a bug and I want the issue.

## What it does not do

Rather than let you find out the hard way:

- `.p12` / `.pfx` / `.jks` keystores are reported as skipped, not parsed
- certificate chains are not validated, only metadata is read
- no mainstream CA issues ML-DSA certificates yet, so "post-quantum ready" currently means "you have generated ML-KEM or ML-DSA keys", which is a thin claim and the tool says so

## Verify the claim yourself

The demo above is the whole point. If you take one thing from this post, take the command:

```bash
ssh-keygen -y -P '' -f ~/.ssh/id_ed25519
```

If it refuses, and a header-reading parser still tells you the fingerprint, then you have confirmed it on your own machine, and you can decide what that means for your threat model.

---

Repo: https://github.com/williamlewis2019/keyledger
PyPI: `pipx install keyledger`
