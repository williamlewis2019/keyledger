"""Tests for the owned/inherited distinction.

The distinction matters more than it looks: if the system CA bundle counted
against your readiness score, every machine on earth would score 0 and the
number would stop meaning anything.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from keyledger import inventory  # noqa: E402
from keyledger.model import Asset, Inventory  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"


class ScopeDetectionTests(unittest.TestCase):
    def test_system_ca_directory_is_inherited(self):
        for path in (
            "/etc/ssl/certs/ca-certificates.crt",
            "/usr/local/share/ca-certificates/foo.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "C:/Program Files/Git/usr/ssl/certs/ca-bundle.crt",
            "/opt/app/node_modules/something/cert.pem",
            "/usr/lib/python3/site-packages/certifi/cacert.pem",
        ):
            with self.subTest(path=path):
                self.assertTrue(inventory._is_inherited(Path(path)))

    def test_project_bundle_is_owned(self):
        """A project is free to call its own bundle ca-bundle.crt."""
        for path in (
            "/home/user/project/tests/fixtures/ca-bundle.crt",
            "C:/work/app/certs/company-root.crt",
            "/home/user/.ssh/id_ed25519.pub",
            "/home/user/.gnupg/pubring.kbx",
        ):
            with self.subTest(path=path):
                self.assertFalse(inventory._is_inherited(Path(path)))

    def test_fixtures_are_owned_not_inherited(self):
        result = inventory.scan([FIXTURES], include_gpg=False)
        self.assertTrue(result.assets)
        for asset in result.assets:
            self.assertEqual(asset.scope, "owned", asset.path)


class ReadinessScoringTests(unittest.TestCase):
    def _inventory(self, *assets: Asset) -> Inventory:
        return Inventory(assets=list(assets))

    def test_inherited_assets_do_not_drag_the_score(self):
        owned = Asset(path="/home/u/.ssh/id", kind="ssh-private", algorithm="ML-KEM-768", risk="none", pqc="ready")
        inherited = Asset(
            path="/etc/ssl/certs/ca.crt",
            kind="x509-bundle",
            risk="critical",
            pqc="vulnerable",
            scope="inherited",
        )
        result = self._inventory(owned, inherited)
        self.assertEqual(result.readiness(), 100)
        # Across all scopes the mean is 50, but the critical finding caps it
        # at 25: a single critical asset must not average out of existence.
        self.assertEqual(result.readiness(scope=None), 25)
        self.assertEqual(result.worst(), "none")
        self.assertEqual(result.worst(scope=None), "critical")

    def test_inherited_only_inventory_scores_100_with_a_warning(self):
        inherited = Asset(path="/etc/ssl/certs/x.crt", kind="x509", risk="critical", scope="inherited")
        result = self._inventory(inherited)
        self.assertEqual(result.readiness(), 100)
        self.assertEqual(result.by_scope(), {"owned": 0, "inherited": 1})

    def test_owned_assets_still_score_normally(self):
        owned = Asset(path="/home/u/.ssh/id_rsa", kind="ssh-private", risk="critical", scope="owned")
        result = self._inventory(owned)
        self.assertEqual(result.readiness(), 0)

    def test_errors_without_assets_are_zero_not_hundred(self):
        result = Inventory(errors=[("/nope", "path does not exist")])
        self.assertEqual(result.readiness(), 0)

    def test_empty_inventory_is_hundred(self):
        self.assertEqual(Inventory().readiness(), 100)


class FixPlanScopeTests(unittest.TestCase):
    def test_fix_skips_inherited_assets(self):
        from keyledger import remediate

        inherited = Asset(
            path="/etc/ssl/certs/ca-bundle.crt",
            kind="x509-bundle",
            risk="critical",
            scope="inherited",
            reason="SHA-1 signatures are rejected",
            action="reissue",
        )
        owned = Asset(
            path="/home/u/.ssh/id_rsa",
            kind="ssh-private",
            risk="high",
            scope="owned",
            reason="RSA-2048 is quantum-vulnerable",
            action="plan replacement",
        )
        steps = remediate.plan(Inventory(assets=[inherited, owned]), threshold="high")
        paths = [step["asset"] for step in steps]
        self.assertIn("/home/u/.ssh/id_rsa", paths)
        self.assertNotIn("/etc/ssl/certs/ca-bundle.crt", paths)


class ReadinessCapTests(unittest.TestCase):
    """One critical asset must not be averaged away by a pile of good ones."""

    def _inv(self, *assets):
        from keyledger.model import Inventory

        return Inventory(assets=list(assets))

    def _assets(self, risk, count):
        from keyledger.model import Asset

        return [Asset(path="p%d" % i, kind="x", risk=risk) for i in range(count)]

    def test_one_critical_cannot_hide_behind_ninety_nine_good_keys(self):
        inventory = self._inv(*self._assets("critical", 1), *self._assets("none", 99))
        self.assertLessEqual(inventory.readiness(), 25)

    def test_one_high_cannot_hide(self):
        inventory = self._inv(*self._assets("high", 1), *self._assets("none", 99))
        self.assertLessEqual(inventory.readiness(), 50)

    def test_clean_inventory_still_scores_100(self):
        inventory = self._inv(*self._assets("none", 10))
        self.assertEqual(inventory.readiness(), 100)

    def test_score_is_monotonic_in_severity(self):
        """Replacing one asset with something worse must never raise the score."""
        order = ["none", "low", "medium", "high", "critical"]
        scores = []
        for risk in order:
            inventory = self._inv(*self._assets(risk, 1), *self._assets("none", 20))
            scores.append(inventory.readiness())
        self.assertEqual(scores, sorted(scores, reverse=True), scores)


class DeduplicationTests(unittest.TestCase):
    """One key is one asset, no matter how many files mention it."""

    def setUp(self):
        import shutil
        import subprocess
        import tempfile
        from pathlib import Path

        if not shutil.which("ssh-keygen"):
            self.skipTest("ssh-keygen not available")
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.key = self.dir / "id_ed25519"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "c", "-f", str(self.key)],
            check=True,
            capture_output=True,
        )
        self.pub = (self.dir / "id_ed25519.pub").read_text(encoding="utf-8").split()

    def tearDown(self):
        self.tmp.cleanup()

    def test_private_public_and_authorized_keys_collapse_to_one(self):
        from keyledger import inventory

        (self.dir / "authorized_keys").write_text(
            "%s %s me@laptop\n" % (self.pub[0], self.pub[1]), encoding="utf-8"
        )
        result = inventory.scan([self.dir], include_gpg=False)
        self.assertEqual(len(result.assets), 1)
        asset = result.assets[0]
        self.assertEqual(asset.kind, "ssh-private")
        self.assertEqual(len(asset.meta["also_at"]), 2)

    def test_known_hosts_entry_is_never_merged_with_a_local_key(self):
        """A pinned host key describes the remote party, not your asset."""
        from keyledger import inventory

        (self.dir / "known_hosts").write_text(
            "server.example %s %s\n" % (self.pub[0], self.pub[1]), encoding="utf-8"
        )
        result = inventory.scan([self.dir], include_gpg=False)
        kinds = sorted(asset.kind for asset in result.assets)
        self.assertIn("known-host", kinds)
        self.assertIn("ssh-private", kinds)

    def test_collapsing_never_hides_a_worse_verdict(self):
        from keyledger import inventory
        from keyledger.model import Asset

        good = Asset(path="a", kind="ssh-public", fingerprint="FP", risk="none")
        bad = Asset(path="b", kind="ssh-private", fingerprint="FP", risk="critical")
        merged = inventory._dedupe([good, bad])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].risk, "critical")


if __name__ == "__main__":
    unittest.main(verbosity=2)
