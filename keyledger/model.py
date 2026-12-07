"""Shared data model."""

from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field

__all__ = ["Asset", "RISK_ORDER", "risk_rank", "Inventory"]

RISK_ORDER = ["critical", "high", "medium", "low", "none", "unknown"]


def utcnow() -> _dt.datetime:
    """Naive UTC 'now'.

    Every timestamp this package parses (X.509 validity, GPG expiry) is naive
    UTC.  Comparing those against ``datetime.now()`` silently compares against
    local time -- an eight-hour error in UTC+8, which is enough to call a
    certificate with four hours left "expired yesterday".
    """
    return _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None)

_RANK = {name: index for index, name in enumerate(RISK_ORDER)}


def risk_rank(risk: str) -> int:
    """Lower is worse.  Used for sorting and ``--fail-on`` thresholds."""
    return _RANK.get(risk, len(RISK_ORDER))


@dataclass
class Asset:
    """One key, certificate, or trust anchor found on the machine."""

    path: str
    kind: str
    """ssh-private | ssh-public | known-host | x509 | gpg"""

    algorithm: str = "unknown"
    bits: int | None = None
    fingerprint: str = ""
    comment: str = ""
    expires: _dt.datetime | None = None
    encrypted: bool | None = None

    risk: str = "unknown"
    pqc: str = "unknown"
    """ready | vulnerable | unknown"""

    scope: str = "owned"
    """owned | inherited

    ``inherited`` means the asset came from an upstream trust store -- the
    system CA bundle, a vendor keyring.  You cannot rotate it, only wait for
    the vendor to.  Counting it against your own readiness score would be
    both unfair and unactionable, so it is reported separately.
    """

    reason: str = ""
    action: str = ""
    meta: dict = field(default_factory=dict)

    @property
    def days_left(self) -> int | None:
        if self.expires is None:
            return None
        return (self.expires - utcnow()).days

    @property
    def expired(self) -> bool:
        return self.days_left is not None and self.days_left < 0

    @property
    def label(self) -> str:
        return self.algorithm if not self.bits else "%s %s" % (self.algorithm, self.bits)

    def sort_key(self):
        return (risk_rank(self.risk), self.path, self.fingerprint)


@dataclass
class Inventory:
    assets: list[Asset] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[tuple[str, str]] = field(default_factory=list)
    scanned_files: int = 0
    excluded: int = 0

    def counts(self) -> dict[str, int]:
        counts = dict.fromkeys(RISK_ORDER, 0)
        for asset in self.assets:
            counts[asset.risk] = counts.get(asset.risk, 0) + 1
        return counts

    def counts_by_pqc(self) -> dict[str, int]:
        counts = {"ready": 0, "vulnerable": 0, "unknown": 0}
        for asset in self.assets:
            counts[asset.pqc] = counts.get(asset.pqc, 0) + 1
        return counts

    #: Score ceiling imposed by the single worst finding.  Without this, one
    #: RSA-1024 next to ninety-nine post-quantum keys would average out to 99%
    #: -- the exact failure the README promises does not happen.
    CAP_BY_WORST = {
        "critical": 25,
        "high": 50,
        "medium": 75,
        "low": 95,
        "unknown": 60,
        "none": 100,
    }

    def readiness(self, scope: str | None = "owned") -> int:
        """0-100.  Mean per-asset readiness, capped by the worst finding.

        An empty inventory scores 100 only if something was actually scanned.
        Scanning a path that does not exist is an unknown, not a pass.

        Only assets you control count towards the score by default.  Inherited
        trust-store certificates are someone else's migration schedule.
        """
        assets = [a for a in self.assets if scope is None or a.scope == scope]
        if not assets:
            return 0 if self.errors else 100

        weights = {"none": 100, "unknown": 50, "low": 80, "medium": 60, "high": 25, "critical": 0}
        mean = sum(weights.get(asset.risk, 50) for asset in assets) / len(assets)
        worst = min(assets, key=lambda a: risk_rank(a.risk)).risk
        cap = self.CAP_BY_WORST.get(worst, 60)
        return int(min(round(mean), cap))

    def worst(self, scope: str | None = "owned") -> str:
        assets = [a for a in self.assets if scope is None or a.scope == scope]
        if not assets:
            return "none"
        return min(assets, key=lambda a: risk_rank(a.risk)).risk

    def by_scope(self) -> dict[str, int]:
        counts = {"owned": 0, "inherited": 0}
        for asset in self.assets:
            counts[asset.scope] = counts.get(asset.scope, 0) + 1
        return counts
