# Show HN: KeyLedger — find which of your keys quantum computers will break

**Draft v1 — for review before posting**

---

## Title (pick one)

1. `Show HN: KeyLedger – find which of your keys quantum computers will break`
2. `Show HN: I audited my SSH keys for post-quantum readiness`
3. `Show HN: Read the algorithm of a passphrase-protected SSH key without the passphrase`

I'd go with **#1**. #3 is the most interesting fact but it reads like a security exploit and will attract the wrong crowd (people asking "is this a vuln?" instead of "does this tool work").

---

## Body

```
I kept seeing "harvest now, decrypt later" stories and realised I had no idea
which of my own keys were affected. So I wrote a tool that walks ~/.ssh, ~/.gnupg
and the system certificate stores, reads the public half of everything it finds,
and grades it against the published migration deadlines.

pipx install keyledger
keyledger scan

It prints a table, or JSON / Markdown / SARIF if you want it in CI.

Two things I think are worth your time:

1. It reads passphrase-protected SSH keys without the passphrase.

   This surprised me too. The openssh-key-v1 format keeps the public half in
   plaintext, before the encrypted block:

       "openssh-key-v1\0" <ciphername> <kdfname> <kdfoptions> <nkeys>
       <publickey1> <encrypted-private-blob>

   So the algorithm, key size, and fingerprint are all readable without
   decrypting anything. I verified this against ssh-keygen: for a key with a
   passphrase, ssh-keygen -y exits 255, while KeyLedger reports
   Ed25519/256/SHA256:IzA3DZ... and that fingerprint matches what ssh-keygen
   produces once you do supply the passphrase.

   I did not expect this to be a discovery — it is documented in PROTOCOL.key —
   but almost nobody I asked knew it, and it is the reason the tool can run on
   a machine without ever touching your secrets. It reads, it never decrypts,
   and there is a test that fails the build if any module gains a network
   import.

2. Readiness is capped by your worst finding.

   My first version averaged the score. One RSA-1024 next to ninety-nine
   ML-KEM keys scored 99%, which is a number that says "nearly done" while the
   one key you must rotate today is still sitting there. Now the score is
   capped at 25% by any critical finding. I only caught this because I wrote
   the README claim ("one bad key drags the score down") and then measured it.

Other decisions that might be interesting:

- Zero runtime dependencies. Reading private keys felt like the wrong place to
  add a supply chain, so DER, X.509 and the OpenSSH wire format are parsed from
  the standard library. 3,200 lines, no cryptography, no pyasn1.
- owned vs inherited. Certificates from the system trust store are listed but
  excluded from your score, because you cannot rotate a root CA. Counting them
  would give every machine on earth a readiness of roughly zero.
- Exit code 2 when nothing was scanned. A path that does not exist is an error,
  not a clean bill of health. An empty directory is a legitimate zero.

Deadlines it uses are the ones actually published: NIST IR 8547 for deprecation
dates, the CA/Browser Forum ballot for P-256 sunsets. It does not invent
timelines.

Things it does not do, since I would rather say so up front:

- .p12 / .pfx / .jks keystores are reported as skipped, not parsed
- certificate chains are not validated, only metadata is read
- no mainstream CA issues ML-DSA certificates yet, so "post-quantum ready"
  currently means "you have generated ML-KEM/ML-DSA keys", which is a thin
  claim and the tool says so

github: https://github.com/williamlewis2019/keyledger
pypi:   https://pypi.org/project/keyledger/
```

---

## Notes on the draft

**Why it might work:** the first paragraph is a personal itch, not a product
pitch. The second section gives away the interesting technical fact for free.
The third admits a bug I shipped and fixed. HN rewards all three.

**Where it might fail:** the "post-quantum" framing is crowded and a chunk of
the audience will read it as crypto-hype. The mitigation is the honest
limitations section — saying "this is a thin claim" preempts the top comment
being "this is a thin claim".

**What I deliberately left out:** no "revolutionary", no "AI-powered", no
comparison table against competitors. Every one of those triggers a hostile
reply.

**Timing:** HN front page is driven by the first 30–60 minutes. Best window is
roughly 13:00–16:00 UTC on a weekday (21:00–24:00 Beijing). If you want to post
today, that means waiting until evening your time.

---

## Alternative angle, if you want something shorter

For r/netsec or a blog post, the single-fact version:

> **You can read the algorithm and fingerprint of a passphrase-protected SSH
> key without the passphrase.**
>
> `openssh-key-v1` stores the public half in plaintext before the encrypted
> blob, so `ssh-keygen -y` refuses the key while a parser that only reads the
> container header can still tell you it is Ed25519, 256 bits, and its exact
> fingerprint. I confirmed the fingerprint matches what `ssh-keygen` reports
> once the passphrase is supplied.
>
> This is why my key-inventory tool can run on a server without ever holding
> your secrets. It is also a good reason to remember that an encrypted private
> key still leaks its identity — if that matters to you, the mitigation is
> file permissions, not encryption.
