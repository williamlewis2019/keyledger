"""Guard: no shipped file may point at a repository that does not exist.

A dead clone URL is invisible to unit tests and fatal in practice: the first
thing a new reader copies is the install command. The README pointed at
`github.com/keyledger/keyledger`, which has never existed, for three releases.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Repo path that was never real. Checked against every user-facing file.
DEAD = "github.com/keyledger/keyledger"

SHIPPED_FILES = [
    "README.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "keyledger/report.py",
]


class TestRepoLinks(unittest.TestCase):
    def test_shipped_files_do_not_link_to_a_dead_repo(self):
        for rel in SHIPPED_FILES:
            with self.subTest(file=rel):
                text = (ROOT / rel).read_text(encoding="utf-8")
                self.assertNotIn(
                    DEAD,
                    text,
                    "%s still points at a repository that does not exist" % rel,
                )


if __name__ == "__main__":
    unittest.main()
