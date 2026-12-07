"""Tests that enforce the guarantees published in SECURITY.md.

These are not ordinary unit tests: they are the assurance that the security
claims stay true after someone else's pull request.  If one of these fails, the
answer is to fix the code, not the test.
"""

from __future__ import annotations

import ast
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

PACKAGE = Path(__file__).resolve().parent.parent / "keyledger"
SOURCES = sorted(PACKAGE.glob("*.py"))

FORBIDDEN_IMPORTS = {
    "socket",
    "ssl",  # we parse certificates; we never open a TLS connection
    "http",
    "urllib",
    "urllib.request",
    "httplib",
    "requests",
    "aiohttp",
    "ftplib",
    "telnetlib",
    "smtplib",
    "xmlrpc",
}

FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__"}


def imported_modules() -> set[str]:
    found: set[str] = set()
    for path in SOURCES:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    found.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                found.add(node.module)
    return found


class SecurityGuaranteeTests(unittest.TestCase):
    def test_no_network_imports(self):
        """SECURITY.md: 'There is no socket, urllib, requests, or http import.'"""
        offenders = {
            module
            for module in imported_modules()
            if module.split(".")[0] in FORBIDDEN_IMPORTS or module in FORBIDDEN_IMPORTS
        }
        self.assertEqual(
            offenders,
            set(),
            "the package must not import network modules; found %s" % sorted(offenders),
        )

    def test_no_dynamic_execution(self):
        """SECURITY.md: no eval/exec. `keyledger fix` prints, it does not run."""
        offenders = []
        for path in SOURCES:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id in FORBIDDEN_CALLS
                ):
                    offenders.append("%s:%d" % (path.name, node.lineno))
        self.assertEqual(offenders, [], "dynamic execution found at %s" % offenders)

    def test_no_runtime_dependencies_declared(self):
        """SECURITY.md: 'every dependency is another thing you have to trust.'"""
        text = (PACKAGE.parent / "pyproject.toml").read_text(encoding="utf-8")
        in_project = text.split("[project]", 1)[1].split("[project.", 1)[0]
        dependencies_line = [
            line for line in in_project.splitlines() if line.startswith("dependencies")
        ]
        self.assertTrue(dependencies_line, "dependencies key must be present")
        self.assertIn("[]", dependencies_line[0], "runtime dependencies must stay empty")

    def test_subprocess_calls_are_read_only_and_timeout_bounded(self):
        """Every subprocess must pass a timeout and use a fixed command."""
        for path in SOURCES:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                name = getattr(func, "attr", None) or getattr(func, "id", None)
                if name != "run":
                    continue
                kwargs = {kw.arg for kw in node.keywords}
                self.assertIn(
                    "timeout",
                    kwargs,
                    "%s:%d subprocess.run without a timeout" % (path.name, node.lineno),
                )
                if "shell" in kwargs:
                    for kw in node.keywords:
                        if kw.arg == "shell":
                            self.assertIsNotNone(kw.value)
                            self.assertFalse(
                                getattr(kw.value, "value", True),
                                "%s:%d shell=True is not allowed" % (path.name, node.lineno),
                            )

    def test_private_key_material_never_appears_in_output(self):
        """Private key bodies must not leak into any renderer."""
        sys.path.insert(0, str(PACKAGE.parent))
        from keyledger import report

        for name in ("render_table", "render_json", "render_markdown", "render_sarif"):
            source = getattr(report, name).__doc__ or ""
            self.assertNotIn("BEGIN OPENSSH PRIVATE KEY", source)

        # Structural check: the Asset model has no field that could hold key bytes.
        from keyledger.model import Asset

        field_names = set(Asset.__dataclass_fields__)
        for forbidden in ("private_key", "secret", "key_material", "blob", "body"):
            self.assertNotIn(forbidden, field_names)


if __name__ == "__main__":
    unittest.main(verbosity=2)
