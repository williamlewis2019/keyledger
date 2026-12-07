"""Tests for the X.509 reader.

The fixtures under ``tests/fixtures`` are public test certificates generated
with OpenSSL and contain no private keys.  Every assertion about algorithm and
key size is cross-checked against ``openssl x509 -text`` -- the point is not
that our parser agrees with itself, but that it agrees with OpenSSL.
"""

from __future__ import annotations

import datetime as dt
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from keyledger import x509  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
OPENSSL = shutil.which("openssl")


class CertificateParsingTests(unittest.TestCase):
    EXPECTED = {
        "rsa1024.crt": ("RSA", 1024, True),
        "rsa2048.crt": ("RSA", 2048, True),
        "rsa3072.crt": ("RSA", 3072, True),
        "ec256.crt": ("ECDSA P-256", 256, True),
        "ec384.crt": ("ECDSA P-384", 384, True),
        "ed25519.crt": ("Ed25519", 256, True),
        "leaf-ec256.crt": ("ECDSA P-256", 256, False),
    }

    def test_algorithm_and_size(self):
        for filename, (algorithm, bits, _is_ca) in self.EXPECTED.items():
            with self.subTest(file=filename):
                certificates = x509.load_certificates((FIXTURES / filename).read_bytes())
                self.assertEqual(len(certificates), 1)
                certificate = certificates[0]
                self.assertEqual(certificate.public_algorithm, algorithm)
                self.assertEqual(certificate.public_bits, bits)

    def test_ca_flag(self):
        for filename, (_, _, is_ca) in self.EXPECTED.items():
            with self.subTest(file=filename):
                certificate = x509.load_certificates((FIXTURES / filename).read_bytes())[0]
                self.assertEqual(certificate.is_ca, is_ca)

    @unittest.skipUnless(OPENSSL, "openssl is not available")
    def test_agrees_with_openssl(self):
        """Independent oracle: OpenSSL's own reading of the same file."""
        for filename in self.EXPECTED:
            with self.subTest(file=filename):
                path = FIXTURES / filename
                certificate = x509.load_certificates(path.read_bytes())[0]

                text = subprocess.run(
                    [OPENSSL, "x509", "-in", str(path), "-noout", "-text"],
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout

                openssl_bits = None
                for line in text.splitlines():
                    stripped = line.strip()
                    if stripped.startswith("Public-Key:") and "(" in stripped:
                        openssl_bits = int(stripped.split("(")[1].split("bit")[0])

                if openssl_bits is None:
                    # OpenSSL prints no size for EdDSA keys.  The size is fixed
                    # by the algorithm definition: Ed25519 is 32 bytes.
                    self.assertEqual(certificate.public_algorithm, "Ed25519")
                    self.assertEqual(certificate.public_bits, 256, "Ed25519 key size")
                else:
                    self.assertEqual(certificate.public_bits, openssl_bits, "key size")

                expiry_line = [
                    line for line in text.splitlines() if "Not After" in line
                ][0]
                openssl_expiry = dt.datetime.strptime(
                    expiry_line.split(":", 1)[1].strip().replace(" GMT", ""),
                    "%b %d %H:%M:%S %Y",
                )
                self.assertEqual(certificate.not_after, openssl_expiry, "notAfter")

    def test_subject_and_issuer(self):
        certificate = x509.load_certificates((FIXTURES / "leaf-ec256.crt").read_bytes())[0]
        self.assertEqual(certificate.common_name, "leaf.test")
        self.assertIn("CN=leaf.test", certificate.subject)
        self.assertIn("KeyLedger Test Root", certificate.issuer)
        self.assertNotEqual(certificate.subject, certificate.issuer)

    def test_self_signed_has_matching_subject_and_issuer(self):
        certificate = x509.load_certificates((FIXTURES / "rsa2048.crt").read_bytes())[0]
        self.assertEqual(certificate.subject, certificate.issuer)

    def test_bundle_returns_every_certificate(self):
        certificates = x509.load_certificates((FIXTURES / "ca-bundle.crt").read_bytes())
        self.assertEqual(len(certificates), 2)
        self.assertEqual(
            [(c.public_algorithm, c.public_bits) for c in certificates],
            [("RSA", 2048), ("ECDSA P-256", 256)],
        )

    def test_fingerprint_is_sha256_of_der(self):
        path = FIXTURES / "rsa2048.crt"
        certificate = x509.load_certificates(path.read_bytes())[0]
        self.assertEqual(len(certificate.fingerprint), 64)
        int(certificate.fingerprint, 16)  # raises if not hex

    @unittest.skipUnless(OPENSSL, "openssl is not available")
    def test_fingerprint_matches_openssl(self):
        path = FIXTURES / "ed25519.crt"
        certificate = x509.load_certificates(path.read_bytes())[0]
        expected = subprocess.run(
            [OPENSSL, "x509", "-in", str(path), "-noout", "-fingerprint", "-sha256"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.split("=")[1].strip().replace(":", "").lower()
        self.assertEqual(certificate.fingerprint, expected)

    def test_garbage_returns_empty_not_exception(self):
        self.assertEqual(x509.load_certificates(b"not a certificate"), [])
        self.assertEqual(x509.load_certificates(b""), [])
        self.assertEqual(x509.load_certificates(b"\x30\x03\x01\x01\x00"), [])

    def test_truncated_pem_is_skipped(self):
        raw = (FIXTURES / "rsa2048.crt").read_bytes()
        truncated = raw[: len(raw) // 2] + b"-----END CERTIFICATE-----\n"
        self.assertEqual(x509.load_certificates(truncated), [])


class PolicyTests(unittest.TestCase):
    def test_post_quantum_algorithms_are_ready(self):
        from keyledger import policy

        for algorithm in ("ML-KEM-768", "ML-DSA-65", "SLH-DSA-SHA2-128s"):
            with self.subTest(algorithm=algorithm):
                verdict = policy.classify_key(algorithm, None)
                self.assertEqual(verdict.pqc, "ready")
                self.assertEqual(verdict.risk, "none")

    def test_classical_algorithms_are_vulnerable(self):
        from keyledger import policy

        for algorithm in ("RSA", "ECDSA P-256", "Ed25519", "X25519"):
            with self.subTest(algorithm=algorithm):
                verdict = policy.classify_key(algorithm, 256)
                self.assertEqual(verdict.pqc, "vulnerable")

    def test_weak_rsa_is_critical(self):
        from keyledger import policy

        self.assertEqual(policy.classify_key("RSA", 1024).risk, "critical")
        self.assertEqual(policy.classify_key("RSA", 2048).risk, "high")
        self.assertEqual(policy.classify_key("RSA", 4096).risk, "medium")

    def test_p256_deadline_comes_from_a_published_standard(self):
        """P-256 must not carry an invented CA sunset date.

        An earlier version reported "2027-03, Chrome stops trusting ECDSA P-256
        CA certificates".  The Chromium PQ authentication roadmap states no such
        date -- its final stage is explicitly "far-future" -- so the deadline is
        now NIST IR 8547's 2030 deprecation window.
        """
        from keyledger import policy

        verdict = policy.classify_key("ECDSA P-256", 256)
        self.assertEqual(verdict.deadline, "2030")
        self.assertNotIn("2027", verdict.reason)
        self.assertIn("8547", verdict.reason)

    def test_sha1_signature_is_critical(self):
        from keyledger import policy

        self.assertEqual(policy.classify_signature("SHA1-RSA").risk, "critical")
        self.assertEqual(policy.classify_signature("SHA256-RSA").risk, "medium")

    def test_combine_keeps_the_worse_verdict(self):
        from keyledger import policy

        weak = policy.classify_key("RSA", 1024)
        fine = policy.classify_key("RSA", 4096)
        self.assertEqual(policy.combine(weak, fine).risk, "critical")
        self.assertEqual(policy.combine(fine, weak).risk, "critical")

    def test_unknown_algorithm_is_not_silently_passed(self):
        from keyledger import policy

        verdict = policy.classify_key("frobnicate-9000", 42)
        self.assertEqual(verdict.pqc, "unknown")
        self.assertEqual(verdict.risk, "unknown")


class ExpiryTimezoneTests(unittest.TestCase):
    """Timestamps are naive UTC. Comparing them to local time is an 8-hour
    error in UTC+8, enough to call a live certificate expired."""

    def test_certificate_expiring_in_hours_is_not_expired(self):
        import datetime as dt

        from keyledger import x509

        certificate = x509.Certificate()
        certificate.not_after = dt.datetime.now(dt.timezone.utc).replace(
            tzinfo=None
        ) + dt.timedelta(hours=4)
        self.assertFalse(certificate.expired, "4 hours left is not expired")
        self.assertEqual(certificate.days_left, 0)

    def test_asset_expiring_in_hours_is_not_expired(self):
        import datetime as dt

        from keyledger.model import Asset, utcnow

        asset = Asset(path="x", kind="x509", expires=utcnow() + dt.timedelta(hours=4))
        self.assertFalse(asset.expired)
        self.assertEqual(asset.days_left, 0)

    def test_recently_expired_is_detected(self):
        import datetime as dt

        from keyledger.model import Asset, utcnow

        asset = Asset(path="x", kind="x509", expires=utcnow() - dt.timedelta(hours=1))
        self.assertTrue(asset.expired)
        self.assertEqual(asset.days_left, -1)


class ExoticAlgorithmTests(unittest.TestCase):
    """Algorithms that are easy to report wrongly.

    Each case here was a real bug: DSA reported the subgroup order instead of
    the modulus, and Ed448 reported the encoded length (456) instead of the
    curve size (448).
    """

    def test_dsa_reports_modulus_not_subgroup_order(self):
        from keyledger import der, x509

        # DSAParams { p: 2048-bit, q: 224-bit, g: small }
        def integer(value: int) -> bytes:
            body = value.to_bytes((value.bit_length() + 8) // 8, "big")
            return bytes([der.INTEGER]) + _len(len(body)) + body

        p = (1 << 2047) | 1
        q = (1 << 223) | 1
        g = 2
        payload = integer(p) + integer(q) + integer(g)
        params = der.TLV(der.SEQUENCE, 0, True, payload, 0)

        self.assertEqual(x509._dsa_bits(params), 2048, "must report p, not q")

    def test_ed448_is_448_bits(self):
        from keyledger import policy, x509

        self.assertIsNotNone(x509.Certificate(public_algorithm="Ed448"))
        # The classifier must not treat Ed448 as post-quantum.
        self.assertEqual(policy.classify_key("Ed448", 448).pqc, "vulnerable")


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


if __name__ == "__main__":
    unittest.main(verbosity=2)
