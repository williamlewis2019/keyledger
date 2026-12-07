"""Tests for the SSH wire-format reader.

Key material is generated at test time with ``ssh-keygen`` into a temporary
directory.  Nothing sensitive is committed to the repository.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from keyledger import sshkey  # noqa: E402

SSH_KEYGEN = shutil.which("ssh-keygen")


def _generate(directory: Path, args: list[str], name: str, passphrase: str = "") -> Path:
    path = directory / name
    subprocess.run(
        [SSH_KEYGEN, "-q", "-N", passphrase, "-C", "fixture-" + name, "-f", str(path)] + args,
        check=True,
        capture_output=True,
    )
    return path


@unittest.skipUnless(SSH_KEYGEN, "ssh-keygen is not available")
class SSHKeyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls._tmp.name)
        cls.keys = {
            "rsa1024": _generate(cls.dir, ["-t", "rsa", "-b", "1024"], "rsa1024"),
            "rsa3072": _generate(cls.dir, ["-t", "rsa", "-b", "3072"], "rsa3072"),
            "ecdsa256": _generate(cls.dir, ["-t", "ecdsa", "-b", "256"], "ecdsa256"),
            "ecdsa521": _generate(cls.dir, ["-t", "ecdsa", "-b", "521"], "ecdsa521"),
            "ed25519": _generate(cls.dir, ["-t", "ed25519"], "ed25519"),
            "encrypted": _generate(
                cls.dir, ["-t", "ed25519"], "encrypted", passphrase="hunter2"
            ),
        }

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_private_key_algorithms(self):
        cases = {
            "rsa1024": ("RSA", 1024),
            "rsa3072": ("RSA", 3072),
            "ecdsa256": ("ECDSA P-256", 256),
            "ecdsa521": ("ECDSA P-521", 521),
            "ed25519": ("Ed25519", 256),
        }
        for name, (algorithm, bits) in cases.items():
            with self.subTest(name=name):
                key = sshkey.parse_private_key(self.keys[name].read_bytes())
                self.assertEqual(key.algorithm, algorithm)
                self.assertEqual(key.bits, bits)
                self.assertFalse(key.encrypted)

    def test_encrypted_private_key_is_readable_without_the_passphrase(self):
        key = sshkey.parse_private_key(self.keys["encrypted"].read_bytes())
        self.assertTrue(key.encrypted)
        self.assertEqual(key.algorithm, "Ed25519")
        self.assertEqual(key.bits, 256)
        self.assertEqual(key.cipher, "aes256-ctr")
        self.assertEqual(key.kdf, "bcrypt")
        # A passphrase-protected key still exposes its fingerprint.
        self.assertTrue(key.fingerprint.startswith("SHA256:"))

    def test_public_and_private_fingerprints_agree(self):
        """The whole point of reading both: they must describe the same key."""
        for name in self.keys:
            with self.subTest(name=name):
                private = sshkey.parse_private_key(self.keys[name].read_bytes())
                public = sshkey.parse_public_line(
                    Path(str(self.keys[name]) + ".pub").read_text(encoding="utf-8")
                )
                self.assertEqual(private.fingerprint, public.fingerprint)

    def test_fingerprint_matches_ssh_keygen(self):
        """Independent check: our SHA256 fingerprint must equal ssh-keygen's."""
        for name in self.keys:
            with self.subTest(name=name):
                expected = subprocess.run(
                    [SSH_KEYGEN, "-l", "-f", str(self.keys[name]) + ".pub"],
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout.split()[1]
                public = sshkey.parse_public_line(
                    Path(str(self.keys[name]) + ".pub").read_text(encoding="utf-8")
                )
                self.assertEqual(public.fingerprint, expected)

    def test_comment_round_trips(self):
        key = sshkey.parse_private_key(self.keys["ed25519"].read_bytes())
        self.assertEqual(key.comment, "fixture-ed25519")

    def test_encrypted_key_comment_is_not_guessed(self):
        key = sshkey.parse_private_key(self.keys["encrypted"].read_bytes())
        # The comment lives in the encrypted section; reporting "" is correct,
        # reporting a guessed value would not be.
        self.assertEqual(key.comment, "")

    def test_known_hosts_line(self):
        line = (
            "example.com,10.0.0.1 "
            + (self.dir / "ed25519.pub").read_text(encoding="utf-8").split()[0]
            + " "
            + (self.dir / "ed25519.pub").read_text(encoding="utf-8").split()[1]
        )
        key = sshkey.parse_known_hosts_line(line)
        self.assertIsNotNone(key)
        self.assertEqual(key.source, "known_hosts")
        self.assertEqual(key.extra["hosts"], "example.com,10.0.0.1")
        self.assertEqual(key.algorithm, "Ed25519")

    def test_hashed_known_hosts_is_flagged(self):
        pub = (self.dir / "ed25519.pub").read_text(encoding="utf-8").split()
        line = "|1|abc=|def= %s %s" % (pub[0], pub[1])
        key = sshkey.parse_known_hosts_line(line)
        self.assertTrue(key.extra["hashed_hosts"])

    def test_garbage_is_rejected_not_crashed(self):
        for payload in (b"", b"not a key", b"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"):
            with self.subTest(payload=payload[:12]), self.assertRaises(sshkey.SSHError):
                sshkey.parse_private_key(payload)

    def test_truncated_blob_raises(self):
        blob = (self.dir / "ed25519.pub").read_text(encoding="utf-8").split()[1]
        import base64

        raw = base64.b64decode(blob)
        with self.assertRaises(sshkey.SSHError):
            sshkey.parse_public_blob(raw[:-8])


if __name__ == "__main__":
    unittest.main(verbosity=2)
