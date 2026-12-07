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
        self.assertEqual(result.readiness(scope=None), 50)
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
