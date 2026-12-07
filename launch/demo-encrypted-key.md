# Demo: reading a passphrase-protected SSH key without the passphrase

Reproducible in about ten seconds. Requires `ssh-keygen` and `keyledger`.

```bash
# 1. Make a key with a passphrase. This one is deliberately long.
ssh-keygen -q -t ed25519 -N 'correct horse battery staple' -C 'demo@laptop' -f /tmp/demo_key

# 2. Ask ssh-keygen for the public key, without the passphrase.
#    -P '' keeps it non-interactive; it will refuse.
ssh-keygen -y -P '' -f /tmp/demo_key
# -> Load key "/tmp/demo_key": incorrect passphrase supplied to decrypt private key
#    exit code 255

# 3. Ask keyledger the same question.
pipx install keyledger      # or: pip install keyledger
keyledger scan /tmp --no-transport
```

Step 3 prints:

```
  RISK      SCOPE     ALGORITHM     BITS  EXPIRES  ASSET
  MEDIUM    owned     Ed25519       256   -        /tmp/demo_key
```

## Why this works

An OpenSSH private key file is not a blob of ciphertext. It is a container:

```
"openssh-key-v1\0"
    string  ciphername          "aes256-ctr"
    string  kdfname             "bcrypt"
    string  kdfoptions          <salt + rounds>
    uint32  nkeys               1
    string  publickey[0]        <-- plaintext, always
    string  encrypted           <-- everything secret lives here
```

The public half sits **outside** the encrypted block. That is by design: the
format needs it to name the key and to allow `ssh-keygen -y` to work on
unencrypted keys without special-casing them.

So a parser that reads only the container header learns:

- the key type (Ed25519)
- the key size (256 bits)
- the exact public key, hence the fingerprint

and never touches the ciphertext, the salt, or the KDF.

## Proof the fingerprint is real

Reading a header is easy to get wrong, so compare against the ground truth:

```bash
# keyledger, no passphrase:
keyledger scan /tmp --json --no-transport | grep fingerprint
# SHA256:IzA3DZUNVuxjhkcEH9ylR880b3V2lY6V7FDebrY6E9E

# ssh-keygen, with the passphrase:
ssh-keygen -y -P 'correct horse battery staple' -f /tmp/demo_key > /tmp/real.pub
ssh-keygen -l -f /tmp/real.pub
# 256 SHA256:IzA3DZUNVuxjhkcEH9ylR880b3V2lY6V7FDebrY6E9E demo@laptop (ED25519)
```

Identical. The encrypted key really does identify itself without being opened.

## Is this a vulnerability?

No. It is documented in `PROTOCOL.key` and `ssh-keygen` has behaved this way
since 6.5 (2014). Encrypting a private key protects the *private* half — the
secret you sign with — and that protection is intact.

What it does mean:

- **An encrypted key still identifies itself.** If you rotate a key because a
  host was compromised, the attacker can see which key was on it, and match it
  to the same key on other hosts, without any passphrase.
- **File permissions matter more than you think.** The reason to `chmod 600` a
  key is not only the private half; it is also that the fingerprint is a
  stable identifier you may not want world-readable.
- **Inventory tools can be safe.** This is the reason KeyLedger can run on a
  production box without ever holding a secret. It reads the header and stops.

## The one-sentence version

> A passphrase-protected SSH key keeps its secret but not its identity:
> `openssh-key-v1` stores the public half in plaintext, so the algorithm, size
> and fingerprint are readable without the passphrase.
