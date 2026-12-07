"""End-to-end CLI tests.

These run the real command and assert on exit codes and output structure,
because that is what a CI gate depends on.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"


def run(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["NO_COLOR"] = "1"
    env["PYTHONPATH"] = str(ROOT)
    return subprocess.run(
        [sys.executable, "-m", "keyledger", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(cwd or ROOT),
        env=env,
        timeout=120,
    )


class CliTests(unittest.TestCase):
    def test_version(self):
        result = run("--version")
        self.assertEqual(result.returncode, 0)
        self.assertIn("keyledger", result.stdout.lower())

    def test_scan_table_output(self):
        result = run("scan", str(FIXTURES), "--no-transport")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("RISK", result.stdout)
        self.assertIn("CRITICAL", result.stdout)
        self.assertIn("rsa1024.crt", result.stdout)

    def test_json_is_valid_and_complete(self):
        result = run("scan", str(FIXTURES), "--json", "--no-transport")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["tool"]["name"], "keyledger")
        self.assertGreaterEqual(len(payload["assets"]), 7)
        for asset in payload["assets"]:
            for field in ("path", "kind", "algorithm", "risk", "pqc", "reason", "action"):
                self.assertIn(field, asset)
            self.assertIn(asset["risk"], {"critical", "high", "medium", "low", "none", "unknown"})
            self.assertIn(asset["pqc"], {"ready", "vulnerable", "unknown"})

    def test_sarif_is_well_formed(self):
        result = run("scan", str(FIXTURES), "--sarif", "--no-transport")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["version"], "2.1.0")
        self.assertEqual(payload["runs"][0]["tool"]["driver"]["name"], "KeyLedger")
        self.assertTrue(payload["runs"][0]["results"])
        for item in payload["runs"][0]["results"]:
            self.assertIn(item["level"], {"error", "warning", "note"})
            self.assertTrue(item["locations"])

    def test_markdown_has_required_sections(self):
        result = run("scan", str(FIXTURES), "--markdown", "--no-transport")
        self.assertEqual(result.returncode, 0, result.stderr)
        for heading in ("## Summary", "## Findings", "## Migration deadlines", "## Method and limits"):
            self.assertIn(heading, result.stdout)

    def test_badge_is_svg(self):
        result = run("scan", str(FIXTURES), "--badge", "--no-transport")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.lstrip().startswith("<svg"))
        self.assertIn("PQC ready", result.stdout)

    def test_fail_on_gate(self):
        self.assertEqual(run("scan", str(FIXTURES), "--no-transport", "--fail-on", "critical").returncode, 1)
        self.assertEqual(run("scan", str(FIXTURES), "--no-transport", "--fail-on", "high").returncode, 1)
        self.assertEqual(run("scan", str(FIXTURES), "--no-transport", "--fail-on", "none").returncode, 0)

    def test_missing_path_is_an_error_not_a_pass(self):
        result = run("scan", str(FIXTURES / "does-not-exist"), "--no-transport")
        self.assertEqual(result.returncode, 2)
        self.assertIn("refusing to report success", result.stderr.lower())

    def test_empty_directory_does_not_claim_readiness(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run("scan", tmp, "--no-transport")
            self.assertEqual(result.returncode, 0)
            self.assertIn("No key material found", result.stdout)
            self.assertNotIn("readiness 100%", result.stdout)
            self.assertIn("readiness n/a", result.stdout)

    def test_fix_prints_commands_and_never_runs_them(self):
        result = run("fix", str(FIXTURES), "--at", "critical")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Nothing here was executed", result.stdout)
        self.assertIn("openssl", result.stdout)

    def test_fix_respects_threshold(self):
        critical_only = run("fix", str(FIXTURES), "--at", "critical").stdout
        everything = run("fix", str(FIXTURES), "--at", "medium").stdout
        self.assertLess(critical_only.count("[CRITICAL]"), everything.count("[CRITICAL]") + 1)
        self.assertNotIn("[MEDIUM]", critical_only)
        self.assertIn("[MEDIUM]", everything)

    def test_output_file_is_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "nested" / "report.json"
            result = run("scan", str(FIXTURES), "--json", "--no-transport", "-o", str(target))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(target.exists())
            json.loads(target.read_text(encoding="utf-8"))


    def test_algorithm_names_are_not_truncated(self):
        """Column insertion must not shift the width used for the algorithm cell."""
        result = run("scan", str(FIXTURES), "--no-transport")
        for algorithm in ("ECDSA P-256", "ECDSA P-384", "Ed25519", "RSA"):
            self.assertIn(algorithm, result.stdout, "algorithm name was truncated")
        self.assertNotIn("ECDSA P-…", result.stdout)


    def test_exclude_skips_matching_paths(self):
        """Deliberately weak test fixtures must be excludable from a real scan."""
        without = run("scan", str(FIXTURES), "--json", "--no-transport")
        self.assertGreater(json.loads(without.stdout)["summary"]["assets"], 0)

        excluded = run("scan", str(FIXTURES), "--json", "--no-transport", "--exclude", "*.crt")
        payload = json.loads(excluded.stdout)
        self.assertEqual(payload["summary"]["assets"], 0)
        self.assertGreater(payload["summary"]["files_excluded"], 0)

    def test_exclude_accepts_substring(self):
        result = run("scan", str(ROOT), "--json", "--no-transport", "--exclude", "tests/fixtures")
        payload = json.loads(result.stdout)
        self.assertEqual(payload["summary"]["assets"], 0, "fixtures should be excluded")


    def test_badge_is_valid_xml_with_hostile_labels(self):
        """A label containing quotes or angle brackets must not break the SVG."""
        import xml.etree.ElementTree as ET

        from keyledger.badge import render_badge

        for label, message in [
            ("keyledger", "50% PQC ready"),
            ('a<b>&"c', 'x"y'),
            ("it's", 'a"b'),
            ("正常", "100%"),
        ]:
            with self.subTest(label=label):
                svg = render_badge(50, label=label, message=message)
                root = ET.fromstring(svg)  # raises on malformed XML
                self.assertEqual(root.get("aria-label"), "%s: %s" % (label, message))


    def test_sarif_uris_are_resolvable(self):
        """GitHub cannot resolve a "~" prefix or a Windows backslash."""
        result = run("scan", str(FIXTURES), "--sarif", "--no-transport")
        payload = json.loads(result.stdout)
        for item in payload["runs"][0]["results"]:
            uri = item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            self.assertNotIn("~", uri, uri)
            self.assertNotIn(chr(92), uri, uri)

    def test_library_accepts_string_paths(self):
        """scan(["dir"]) must not blow up because the caller passed a str."""
        from keyledger import inventory

        result = inventory.scan([str(FIXTURES)], include_gpg=False)
        self.assertGreater(len(result.assets), 0)

    def test_bare_path_implies_scan(self):
        result = run(str(FIXTURES), "--no-transport")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("RISK", result.stdout)

    def test_deadlines(self):
        result = run("deadlines")
        self.assertEqual(result.returncode, 0)
        self.assertIn("NIST IR 8547", result.stdout)

    def test_help_is_not_empty(self):
        result = run("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("keyledger", result.stdout.lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
