"""Renderers: terminal table, JSON, Markdown, SARIF."""

from __future__ import annotations

import datetime as _dt
import json
import os
from pathlib import Path

from . import __version__
from .model import RISK_ORDER, Inventory, risk_rank
from .policy import DEADLINES

__all__ = [
    "render_table",
    "render_json",
    "render_markdown",
    "render_sarif",
    "RESET",
    "COLORS",
]

RESET = "\033[0m"
COLORS = {
    "critical": "\033[1;91m",
    "high": "\033[91m",
    "medium": "\033[93m",
    "low": "\033[2m",
    "none": "\033[92m",
    "unknown": "\033[96m",
    "dim": "\033[2m",
    "bold": "\033[1m",
    "green": "\033[92m",
    "red": "\033[91m",
    "yellow": "\033[93m",
}


def _paint(text: str, color: str, enabled: bool) -> str:
    if not enabled or color not in COLORS:
        return text
    return COLORS[color] + text + RESET


def _visible_len(text: str) -> int:
    """Length ignoring ANSI escapes."""
    length = 0
    index = 0
    while index < len(text):
        if text[index] == "\033":
            while index < len(text) and text[index] not in "mK":
                index += 1
        else:
            length += 1
        index += 1
    return length


def _pad(text: str, width: int, align: str = "left") -> str:
    gap = max(0, width - _visible_len(text))
    if align == "right":
        return " " * gap + text
    return text + " " * gap


def _shorten(text: str, width: int) -> str:
    if width <= 1 or _visible_len(text) <= width:
        return text
    return text[: width - 1] + "…"


def _display_path(path: str) -> str:
    home = str(Path.home())
    if path.startswith(home):
        path = "~" + path[len(home) :]
    return path.replace(os.sep, "/")


def _asset_label(asset) -> str:
    """Path, plus the host for known_hosts entries -- the path alone is useless there."""
    label = _display_path(asset.path)
    hosts = (asset.meta or {}).get("hosts")
    if hosts:
        first = hosts.split(",")[0]
        if first.startswith("|1|"):
            first = "hashed"
        label += " [" + first + "]"

    also = (asset.meta or {}).get("also_at") or []
    if also:
        # Say out loud that one key lives in several places: the reader may
        # think they have four findings when they have one key to rotate.
        label += "  +%d more" % len(also)
    return label


def _fmt_expiry(asset, today=None) -> str:
    if asset.expires is None:
        return "-"
    days = asset.days_left
    if days is None:
        return "-"
    if days < 0:
        return "EXPIRED"
    if days <= 90:
        return "%dd" % days
    return asset.expires.strftime("%Y-%m-%d")


# ---------------------------------------------------------------------------
# terminal
# ---------------------------------------------------------------------------


def render_table(
    inventory: Inventory,
    color: bool = True,
    transport: dict | None = None,
    show_reason: bool = True,
) -> str:
    lines = []
    counts = inventory.counts()
    readiness = inventory.readiness()

    if inventory.assets:
        readiness_text = "readiness " + _paint(
            "%d%%" % readiness, _readiness_color(readiness), color
        )
    else:
        # Zero assets is "nothing to measure", never "everything is fine".
        readiness_text = "readiness " + _paint("n/a", "dim", color)

    headline = [
        _paint("KeyLedger", "bold", color),
        "v" + __version__,
        "%d assets" % len(inventory.assets),
        "%d files" % inventory.scanned_files,
        *(["%d excluded" % inventory.excluded] if inventory.excluded else []),
        readiness_text,
    ]
    lines.append("  ".join(headline))
    lines.append("")

    if not inventory.assets:
        missing = [
            path for path, message in inventory.errors if "does not exist" in message
        ]
        if missing:
            # Reporting 100% readiness for a path that does not exist would be
            # the single most misleading output this tool could produce.
            lines.append(
                "  " + _paint("nothing scanned", "red", color)
                + " — %d path(s) not found:" % len(missing)
            )
            for path in missing[:5]:
                lines.append("    " + _display_path(path))
            lines.append("")
            lines.append("  Readiness is unknown, not 100%.")
        else:
            lines.append("  No key material found.")
        if inventory.notes:
            lines.append("")
            for note in inventory.notes:
                lines.append("  " + _paint("note:", "dim", color) + " " + note)
        return "\n".join(lines)

    headers = ["RISK", "SCOPE", "ALGORITHM", "BITS", "EXPIRES", "ASSET"]
    widths = [9, 9, 13, 5, 8, 0]
    header_line = "  " + " ".join(
        _pad(header, width) for header, width in zip(headers[:-1], widths[:-1], strict=True)
    ) + " " + headers[-1]
    lines.append(_paint(header_line, "dim", color))

    previous_reason = ""
    for asset in inventory.assets:
        risk_text = _paint(_pad(asset.risk.upper(), widths[0]), asset.risk, color)
        algorithm = _shorten(asset.algorithm, widths[2])
        bits = str(asset.bits) if asset.bits else "-"
        expires = _fmt_expiry(asset)

        scope_text = (
            _paint(_pad("inherited", widths[1]), "dim", color)
            if asset.scope == "inherited"
            else _pad("owned", widths[1])
        )
        row = "  %s %s %s %s %s %s" % (
            risk_text,
            scope_text,
            _pad(algorithm, widths[2]),
            _pad(bits, widths[3]),
            _pad(expires, widths[4]),
            _asset_label(asset),
        )
        lines.append(row)
        # Repeating the same sentence ten times trains people to stop reading.
        if show_reason and asset.reason and asset.reason != previous_reason:
            lines.append(
                "  %s %s" % (" " * widths[0], _paint(_shorten(asset.reason, 100), "dim", color))
            )
        previous_reason = asset.reason

    lines.append("")
    summary_bits = []
    for level in RISK_ORDER:
        if counts.get(level):
            summary_bits.append(
                "%s %s" % (_paint(str(counts[level]), level, color), level)
            )
    if summary_bits:
        lines.append("  " + "  ·  ".join(summary_bits))

    scopes = inventory.by_scope()
    if scopes.get("inherited"):
        lines.append(
            "  "
            + _paint(
                "%d inherited asset(s) excluded from the readiness score"
                % scopes["inherited"],
                "dim",
                color,
            )
        )

    if transport is not None:
        lines.append("")
        if transport.get("available"):
            version = transport.get("version") or "ssh"
            if transport.get("ready"):
                lines.append(
                    "  transport  %s  %s"
                    % (
                        _paint("hybrid KEX available", "green", color),
                        _paint(transport.get("pqc_kex", [""])[0], "dim", color),
                    )
                )
            else:
                lines.append(
                    "  transport  %s"
                    % _paint("no hybrid KEX -- upgrade OpenSSH", "red", color)
                )
            if transport.get("weak"):
                lines.append(
                    "  legacy KEX %s" % _paint(", ".join(transport["weak"][:3]), "yellow", color)
                )
            lines.append("  " + _paint(version, "dim", color))
        else:
            lines.append("  transport  " + _paint(transport.get("reason", "unknown"), "dim", color))

    if inventory.notes:
        lines.append("")
        for note in inventory.notes:
            lines.append("  " + _paint("note:", "dim", color) + " " + note)
    if inventory.errors:
        lines.append("")
        for path, message in inventory.errors[:10]:
            lines.append("  " + _paint("skip:", "dim", color) + " " + _display_path(path) + " — " + message)

    return "\n".join(lines)


def _readiness_color(readiness: int) -> str:
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "yellow"
    return "red"


# ---------------------------------------------------------------------------
# structured
# ---------------------------------------------------------------------------


def asset_to_dict(asset) -> dict:
    return {
        "path": asset.path,
        "kind": asset.kind,
        "algorithm": asset.algorithm,
        "bits": asset.bits,
        "fingerprint": asset.fingerprint,
        "comment": asset.comment,
        "expires": asset.expires.isoformat() if asset.expires else None,
        "days_left": asset.days_left,
        "encrypted": asset.encrypted,
        "risk": asset.risk,
        "pqc": asset.pqc,
        "scope": asset.scope,
        "reason": asset.reason,
        "action": asset.action,
        "meta": asset.meta,
    }


def _summary(inventory: Inventory) -> dict:
    return {
        "assets": len(inventory.assets),
        "files_scanned": inventory.scanned_files,
        "files_excluded": inventory.excluded,
        "readiness": inventory.readiness(),
        "readiness_all_scopes": inventory.readiness(scope=None),
        "worst": inventory.worst(),
        "scopes": inventory.by_scope(),
        "counts": inventory.counts(),
        "pqc": inventory.counts_by_pqc(),
    }


def render_json(inventory: Inventory, transport: dict | None = None) -> str:
    payload = {
        "tool": {"name": "keyledger", "version": __version__},
        "generated_at": _dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "summary": _summary(inventory),
        "transport": transport,
        "assets": [asset_to_dict(asset) for asset in inventory.assets],
        "notes": inventory.notes,
        "errors": [{"path": path, "error": message} for path, message in inventory.errors],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_markdown(inventory: Inventory, transport: dict | None = None) -> str:
    summary = _summary(inventory)
    now = _dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    lines = [
        "# Post-quantum readiness inventory",
        "",
        "Generated by **KeyLedger %s** on %s." % (__version__, now),
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        "| Assets found | %d |" % summary["assets"],
        "| Files scanned | %d |" % summary["files_scanned"],
        "| Readiness score | **%d / 100** |" % summary["readiness"],
        "| Worst finding | %s |" % summary["worst"].upper(),
        "",
    ]

    counts = summary["counts"]
    if summary["assets"]:
        lines += [
            "| Risk | Count |",
            "| --- | --- |",
        ]
        for level in RISK_ORDER:
            if counts.get(level):
                lines.append("| %s | %d |" % (level.upper(), counts[level]))
        lines.append("")

    if transport and transport.get("available"):
        lines += ["## SSH transport", ""]
        lines.append("- Client: `%s`" % (transport.get("version") or "ssh"))
        if transport.get("ready"):
            lines.append("- Hybrid key exchange: **available** (`%s`)" % transport["pqc_kex"][0])
        else:
            lines.append("- Hybrid key exchange: **not available** — upgrade OpenSSH")
        if transport.get("weak"):
            lines.append("- Legacy KEX still advertised: `%s`" % "`, `".join(transport["weak"][:4]))
        lines.append("")

    if summary["assets"]:
        lines += ["## Findings", ""]
        for level in RISK_ORDER:
            group = [asset for asset in inventory.assets if asset.risk == level]
            if not group:
                continue
            lines.append("### %s (%d)" % (level.upper(), len(group)))
            lines.append("")
            lines.append("| Asset | Algorithm | Bits | Expires | Why it matters | Action |")
            lines.append("| --- | --- | --- | --- | --- | --- |")
            for asset in group:
                lines.append(
                    "| `%s` | %s | %s | %s | %s | %s |"
                    % (
                        _display_path(asset.path),
                        asset.algorithm,
                        asset.bits or "-",
                        asset.expires.strftime("%Y-%m-%d") if asset.expires else "-",
                        _escape(asset.reason),
                        _escape(asset.action),
                    )
                )
            lines.append("")

    lines += [
        "## Migration deadlines",
        "",
        "| Date | Milestone |",
        "| --- | --- |",
    ]
    for date, description in DEADLINES:
        lines.append("| %s | %s |" % (date, description))
    lines.append("")

    lines += [
        "## Method and limits",
        "",
        "- Read-only. KeyLedger never decrypts private keys and never leaves the machine.",
        "- Algorithm and size come from the public half of each key and from the",
        "  certificate's SubjectPublicKeyInfo.",
        "- `ready` means the asset uses a NIST post-quantum algorithm (FIPS 203/204/205).",
        "  Everything else is `vulnerable`, including Ed25519.",
        "- This is a prioritisation aid, not an audit opinion or a compliance certificate.",
        "",
    ]

    if inventory.notes:
        lines += ["## Notes", ""]
        for note in inventory.notes:
            lines.append("- " + note)
        lines.append("")
    if inventory.errors:
        lines += ["## Skipped paths", ""]
        for path, message in inventory.errors:
            lines.append("- `%s` — %s" % (_display_path(path), message))
        lines.append("")

    return "\n".join(lines)


def _escape(text: str) -> str:
    return (text or "").replace("|", "\\|").replace("\n", " ")


# ---------------------------------------------------------------------------
# SARIF 2.1.0 -- uploadable to GitHub code scanning
# ---------------------------------------------------------------------------


def render_sarif(inventory: Inventory, include_below: str = "medium") -> str:
    threshold = risk_rank(include_below)

    rules = []
    for level in RISK_ORDER:
        if level == "unknown":
            continue
        rules.append(
            {
                "id": "KL_" + level.upper(),
                "name": "KeyLedger" + level.title(),
                "shortDescription": {"text": "%s post-quantum risk" % level},
                "helpUri": "https://github.com/williamlewis2019/keyledger#readme",
                "properties": {"tags": ["security", "cryptography", "post-quantum"]},
            }
        )

    results = []
    for asset in inventory.assets:
        if risk_rank(asset.risk) > threshold:
            continue
        results.append(
            {
                "ruleId": "KL_" + asset.risk.upper(),
                "level": _sarif_level(asset.risk),
                "message": {
                    "text": "%s: %s (%s). %s"
                    % (asset.algorithm, asset.reason, asset.pqc, asset.action)
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": _sarif_uri(asset.path),
                                "uriBaseId": "%SRCROOT%",
                            }
                        }
                    }
                ],
                "properties": {
                    "algorithm": asset.algorithm,
                    "bits": asset.bits,
                    "fingerprint": asset.fingerprint,
                },
            }
        )

    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "KeyLedger",
                        "version": __version__,
                        "informationUri": "https://github.com/williamlewis2019/keyledger",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _sarif_level(risk: str) -> str:
    return {"critical": "error", "high": "error", "medium": "warning", "low": "note"}.get(
        risk, "note"
    )


def _sarif_uri(path: str) -> str:
    """A URI GitHub can resolve.

    SARIF consumers need a real path or a path relative to %SRCROOT%; "~" is
    not a path component they expand, so a tilde-prefixed URI silently fails to
    locate the file and the finding shows up unanchored.  Forward slashes are
    required by the spec.
    """
    if path.startswith("gpg:"):
        return path

    resolved = Path(path)
    try:
        root = Path.cwd().resolve()
        resolved_abs = resolved.resolve()
        return resolved_abs.relative_to(root).as_posix()
    except (OSError, ValueError):
        pass

    home = Path.home()
    try:
        return Path("~/").joinpath(resolved.relative_to(home)).as_posix()
    except ValueError:
        return resolved.as_posix()
