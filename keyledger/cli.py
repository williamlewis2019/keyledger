"""Command line interface."""

from __future__ import annotations

import argparse
import contextlib
import os
import sys
from pathlib import Path

from . import __version__, remediate, report
from . import badge as badge_module
from . import inventory as inventory_module
from .model import RISK_ORDER, risk_rank

PROG = "keyledger"

DESCRIPTION = """\
Post-quantum readiness inventory for SSH keys, GPG keys and X.509 certificates.

Read-only. Nothing is decrypted, uploaded, or rotated. Run it, read the report,
decide what to migrate first.
"""

EPILOG = """\
examples:
  keyledger                            scan ~/.ssh and ~/.gnupg
  keyledger scan /srv/keys --json      machine-readable output
  keyledger scan --markdown -o r.md    compliance-ready report
  keyledger scan --fail-on high        CI gate: exit 1 on high or worse
  keyledger fix                        print the migration commands
  keyledger badge --write badge.svg    embed readiness in a README

A readiness score of 100 means every asset uses a NIST post-quantum algorithm.
Anything else is a finding, not a failure of the tool.
"""


def _force_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, OSError):
            stream.reconfigure(encoding="utf-8", errors="replace")


def _use_color(args) -> bool:
    if getattr(args, "no_color", False):
        return False
    if getattr(args, "color", False):
        return True
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    return sys.stdout.isatty()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)

    subparsers = parser.add_subparsers(dest="command", metavar="command")

    scan = subparsers.add_parser(
        "scan",
        help="inventory keys and certificates (default)",
        description="Inventory keys and certificates. Read-only.",
    )
    scan.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="files or directories to scan (default: ~/.ssh and ~/.gnupg)",
    )
    _add_output_options(scan)
    scan.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "none"],
        default="none",
        help="exit 1 when any finding is at or above this level (default: none)",
    )
    scan.add_argument(
        "--exclude",
        action="append",
        metavar="PATTERN",
        help="skip paths matching a glob or substring (repeatable)",
    )
    scan.add_argument("--no-gpg", action="store_true", help="skip the OpenPGP keyring")
    scan.add_argument("--no-transport", action="store_true", help="skip the SSH transport check")
    scan.add_argument("--no-reason", action="store_true", help="one line per asset")

    fix = subparsers.add_parser(
        "fix",
        help="print migration commands (never executes them)",
        description="Print migration commands for every finding. Nothing is executed.",
    )
    fix.add_argument("paths", nargs="*", type=Path, help="paths to scan")
    fix.add_argument(
        "--at",
        choices=["critical", "high", "medium", "low"],
        default="medium",
        help="include findings at or above this level (default: medium)",
    )
    fix.add_argument(
        "--exclude",
        action="append",
        metavar="PATTERN",
        help="skip paths matching a glob or substring (repeatable)",
    )
    fix.add_argument("--no-gpg", action="store_true", help="skip the OpenPGP keyring")
    fix.add_argument("-o", "--out", type=Path, help="write the plan to a file")
    fix.add_argument("--no-color", action="store_true", help="disable ANSI colour")

    badge = subparsers.add_parser(
        "badge", help="write an SVG readiness badge", description="Write an SVG readiness badge."
    )
    badge.add_argument("paths", nargs="*", type=Path, help="paths to scan")
    badge.add_argument("-o", "--out", type=Path, help="write the badge to a file")
    badge.add_argument("--label", default="keyledger", help="left-hand label (default: keyledger)")
    badge.add_argument(
        "--exclude",
        action="append",
        metavar="PATTERN",
        help="skip paths matching a glob or substring (repeatable)",
    )
    badge.add_argument("--no-gpg", action="store_true", help="skip the OpenPGP keyring")

    subparsers.add_parser("deadlines", help="show published migration deadlines")

    return parser


def _add_output_options(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--json", action="store_true", help="emit JSON")
    group.add_argument("--markdown", "--md", action="store_true", help="emit a Markdown report")
    group.add_argument("--sarif", action="store_true", help="emit SARIF 2.1.0")
    group.add_argument("--badge", action="store_true", help="emit an SVG badge")
    parser.add_argument("-o", "--out", type=Path, help="write output to a file")
    parser.add_argument("--color", action="store_true", help="force ANSI colour")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colour")


def _write(text: str, out: Path | None) -> None:
    if out is None:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
        return
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text + ("" if text.endswith("\n") else "\n"), encoding="utf-8")
    sys.stderr.write("wrote %s\n" % out)


def _scan(args) -> tuple:
    roots = [path.expanduser().resolve() for path in args.paths] or None
    result = inventory_module.scan(
        roots,
        include_gpg=not getattr(args, "no_gpg", False),
        exclude=getattr(args, "exclude", None),
    )
    transport = None
    if not getattr(args, "no_transport", False):
        transport = inventory_module.ssh_transport()
    return result, transport


def cmd_scan(args) -> int:
    inventory, transport = _scan(args)
    if args.json:
        _write(report.render_json(inventory, transport), args.out)
    elif args.markdown:
        _write(report.render_markdown(inventory, transport), args.out)
    elif args.sarif:
        _write(report.render_sarif(inventory), args.out)
    elif args.badge:
        _write(badge_module.render_badge(inventory.readiness()), args.out)
    else:
        _write(
            report.render_table(
                inventory,
                color=_use_color(args),
                transport=transport,
                show_reason=not args.no_reason,
            ),
            args.out,
        )

    # A gate that passes because the path did not exist is worse than no gate.
    # An empty directory is a legitimate answer; a missing one is not.
    missing = [path for path, message in inventory.errors if "does not exist" in message]
    if missing and inventory.scanned_files == 0:
        sys.stderr.write(
            "keyledger: %d path(s) do not exist; refusing to report success\n" % len(missing)
        )
        for path in missing:
            sys.stderr.write("  " + path + "\n")
        return 2

    if args.fail_on != "none":
        limit = risk_rank(args.fail_on)
        for asset in inventory.assets:
            if risk_rank(asset.risk) <= limit:
                sys.stderr.write(
                    "keyledger: %s finding at %s\n" % (asset.risk, asset.path)
                )
                return 1
    return 0


def cmd_fix(args) -> int:
    inventory, _transport = _scan(args)
    steps = remediate.plan(inventory, threshold=args.at)
    _write(remediate.render_plan(steps), args.out)
    return 0


def cmd_badge(args) -> int:
    inventory, _transport = _scan(args)
    _write(badge_module.render_badge(inventory.readiness(), label=args.label), args.out)
    return 0


def cmd_deadlines(_args) -> int:
    from .policy import DEADLINES

    width = max(len(date) for date, _ in DEADLINES)
    for date, description in DEADLINES:
        sys.stdout.write("%-*s  %s\n" % (width, date, description))
    return 0


COMMANDS = {
    "scan": cmd_scan,
    "fix": cmd_fix,
    "badge": cmd_badge,
    "deadlines": cmd_deadlines,
}


def main(argv: list[str] | None = None) -> int:
    _force_utf8()
    argv = list(sys.argv[1:] if argv is None else argv)

    # ``keyledger ~/.ssh`` behaves like ``keyledger scan ~/.ssh``.
    if argv and argv[0] not in COMMANDS and not argv[0].startswith("-"):
        argv.insert(0, "scan")
    if argv and argv[0] == "--version":
        print("%s %s" % (PROG, __version__))
        return 0

    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        # Bare invocation: default to scan with default paths.
        args = parser.parse_args(["scan"])

    handler = COMMANDS.get(args.command)
    if handler is None:
        parser.print_help()
        return 2
    try:
        return handler(args)
    except KeyboardInterrupt:
        sys.stderr.write("\ninterrupted\n")
        return 130
    except BrokenPipeError:
        return 0


__all__ = ["main", "build_parser", "RISK_ORDER"]
