"""Migration command generation.

Everything here is *printed*, never executed.  A tool that rotates production
keys without asking is a liability, not a feature.
"""

from __future__ import annotations

import re
import shlex
from pathlib import Path

from .model import Inventory, risk_rank

__all__ = ["plan", "render_plan"]

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def _q(text: str) -> str:
    return shlex.quote(text)


def _suggest_name(path: str) -> str:
    stem = Path(path).name
    stem = re.sub(r"\.(pub|pem|crt|cer|der|key)$", "", stem)
    stem = _SAFE_NAME.sub("_", stem) or "key"
    return stem + "_2026"


def plan(inventory: Inventory, threshold: str = "medium") -> list[dict]:
    """Return migration steps for every asset at or above *threshold*."""
    limit = risk_rank(threshold)
    steps: list[dict] = []

    for asset in inventory.assets:
        if risk_rank(asset.risk) > limit:
            continue
        if asset.risk in ("none", "unknown"):
            continue
        if asset.scope == "inherited":
            # Printing "reissue this root CA" for a certificate in
            # /etc/ssl/certs would be advice the reader cannot act on.
            continue

        if asset.kind == "ssh-private":
            new_name = _suggest_name(asset.path)
            directory = str(Path(asset.path).parent)
            comment = asset.comment or "rotated-2026"
            steps.append(
                {
                    "asset": asset.path,
                    "risk": asset.risk,
                    "why": asset.reason,
                    "commands": [
                        "# 1. create the replacement (do not overwrite the old key)",
                        "ssh-keygen -t ed25519 -a 100 -C %s -f %s"
                        % (_q(comment), _q(str(Path(directory) / new_name))),
                        "",
                        "# 2. install the new public key on every host that trusted the old one",
                        "ssh-copy-id -i %s.pub user@host"
                        % _q(str(Path(directory) / new_name)),
                        "",
                        "# 3. prove it works, then remove the old line from ~/.ssh/authorized_keys",
                        "ssh -o IdentitiesOnly=yes -i %s user@host"
                        % _q(str(Path(directory) / new_name)),
                        "",
                        "# 4. keep the old key for 7 days, then shred it",
                        "# shred -u %s" % _q(asset.path),
                        "",
                        "# 5. the transport is the bigger win: prefer a hybrid KEX",
                        "ssh -Q kex | grep -E 'mlkem|sntrup'",
                        "# add to ~/.ssh/config:",
                        "#   KexAlgorithms mlkem768x25519-sha256,curve25519-sha256",
                    ],
                    "note": (
                        "OpenSSH does not ship ML-DSA host/user keys yet. "
                        "Ed25519 plus a hybrid KEX is the strongest combination "
                        "available today."
                    ),
                }
            )
            continue

        if asset.kind == "ssh-public":
            steps.append(
                {
                    "asset": asset.path,
                    "risk": asset.risk,
                    "why": asset.reason,
                    "commands": [
                        "# regenerate the key pair; the public file is replaced by ssh-keygen",
                        "ssh-keygen -t ed25519 -a 100 -f %s"
                        % _q(str(Path(asset.path).with_suffix(""))),
                    ],
                    "note": "If this key is deployed to servers, treat it as a rotation.",
                }
            )
            continue

        if asset.kind == "known-host":
            host = (asset.meta or {}).get("hosts", "host")
            steps.append(
                {
                    "asset": asset.path,
                    "risk": asset.risk,
                    "why": asset.reason,
                    "commands": [
                        "# re-pin the host key after the server rotates it",
                        "ssh-keygen -R %s" % _q(host.split(",")[0]),
                        "ssh -o StrictHostKeyChecking=accept-new %s" % _q(host.split(",")[0]),
                    ],
                    "note": "Verify the new fingerprint out-of-band before accepting it.",
                }
            )
            continue

        if asset.kind in ("x509", "x509-bundle"):
            meta = asset.meta or {}
            subject = meta.get("subject")
            if not subject and meta.get("algorithms"):
                subject = "%d certificates: %s" % (
                    meta.get("certificates", 0),
                    ", ".join("%s x%d" % (k, v) for k, v in meta["algorithms"].items()),
                )
            steps.append(
                {
                    "asset": asset.path,
                    "risk": asset.risk,
                    "why": asset.reason,
                    "commands": [
                        "# 1. inspect what is actually deployed",
                        "openssl x509 -in %s -noout -subject -issuer -dates -text | head -40"
                        % _q(asset.path),
                        "",
                        "# 2. reissue from a CA that publishes a post-quantum roadmap",
                        "#    (the CA, not you, decides the signature algorithm)",
                        "",
                        "# 3. after replacement, verify the new chain still validates",
                        "openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt %s"
                        % _q(asset.path),
                    ],
                    "note": "Subject: %s" % (subject or "unknown"),
                }
            )
            continue

        if asset.kind == "gpg":
            key_id = asset.fingerprint or "KEYID"
            steps.append(
                {
                    "asset": asset.path,
                    "risk": asset.risk,
                    "why": asset.reason,
                    "commands": [
                        "# generate a modern primary key with a signing subkey",
                        "gpg --quick-generate-key 'Name <you@example.com>' ed25519 sign 2y",
                        "",
                        "# then publish and retire the old key",
                        "gpg --send-keys %s" % _q(key_id),
                        "gpg --export-secret-keys %s > backup-%s.asc" % (_q(key_id), _q(key_id)),
                    ],
                    "note": "Revoke the old key with a revocation certificate; do not just delete it.",
                }
            )
            continue

        steps.append(
            {
                "asset": asset.path,
                "risk": asset.risk,
                "why": asset.reason,
                "commands": ["# manual review required (%s)" % asset.kind],
                "note": asset.action,
            }
        )

    return steps


def render_plan(steps: list[dict]) -> str:
    if not steps:
        return "Nothing to migrate at this threshold."

    lines = [
        "# KeyLedger migration plan",
        "# Review every command before running it. Nothing here was executed.",
        "",
    ]
    for index, step in enumerate(steps, start=1):
        lines.append(
            "%d. [%s] %s" % (index, step["risk"].upper(), step["asset"])
        )
        lines.append("   why: %s" % step["why"])
        for command in step["commands"]:
            lines.append("   " + command if command else "")
        if step.get("note"):
            lines.append("   note: %s" % step["note"])
        lines.append("")
    return "\n".join(lines)
