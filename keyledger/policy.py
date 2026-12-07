"""Risk classification.

The rules encode a simple, defensible position:

* Every classical public-key algorithm (RSA, DSA, ECDSA, EdDSA, X25519...) is
  quantum-vulnerable for *long-lived* secrets.  Shor's algorithm breaks all of
  them; only the migration deadline differs.
* Urgency is driven by three things: (a) how broken the algorithm already is
  classically, (b) published deprecation dates, and (c) how long the secret
  must stay confidential.
* "Ready" is reserved for NIST post-quantum algorithms (FIPS 203/204/205:
  ML-KEM, ML-DSA, SLH-DSA).  Nothing else gets that label.

Nothing here is a compliance certificate.  It is a prioritisation tool.
"""

from __future__ import annotations

from dataclasses import dataclass

from .model import risk_rank

__all__ = [
    "Verdict",
    "classify_key",
    "classify_signature",
    "combine",
    "READY_ALGORITHMS",
    "DEADLINES",
]

READY_ALGORITHMS = ("ML-KEM", "ML-DSA", "SLH-DSA")

# Public, checkable migration milestones.  Kept as data so the report can cite
# them without hard-coding prose in three places.
#
# Only dates that a published document actually states belong here.  An earlier
# version of this list carried "2027-03, Chrome stops trusting ECDSA P-256 CA
# certificates"; the Chromium post-quantum authentication roadmap
# (chromium-security/post-quantum-auth-roadmap) gives no such date and calls its
# final stage "far-future".  A tool that tells you what to rotate cannot invent
# deadlines, so the entry is gone and NIST IR 8547 replaced it.
DEADLINES = [
    ("2030", "NIST IR 8547: classical public-key algorithms deprecated"),
    ("2030", "NSA CNSA 2.0: new national-security systems must be quantum-resistant"),
    ("2033", "NSA CNSA 2.0: all national-security systems migrated"),
    ("2035", "NIST IR 8547: classical public-key algorithms disallowed"),
]


@dataclass(frozen=True)
class Verdict:
    risk: str
    pqc: str
    reason: str
    action: str
    deadline: str = ""


def _is_ready(algorithm: str) -> bool:
    upper = algorithm.upper()
    return any(upper.startswith(prefix) for prefix in READY_ALGORITHMS)


def classify_key(algorithm: str, bits: int | None) -> Verdict:
    """Classify a public-key algorithm and size."""
    name = (algorithm or "unknown").strip()
    upper = name.upper()

    if _is_ready(name):
        return Verdict(
            "none",
            "ready",
            "NIST post-quantum algorithm (FIPS 203/204/205)",
            "No action. Track parameter-set guidance as it lands.",
            "done",
        )

    if upper.startswith("DSA") or upper.startswith("SSH-DSS"):
        return Verdict(
            "critical",
            "vulnerable",
            "DSA is deprecated and 1024-bit parameters are below any current margin",
            "Remove it. DSA has no post-quantum successor and no reason to exist.",
            "now",
        )

    if upper.startswith("RSA"):
        if bits is not None and bits < 2048:
            return Verdict(
                "critical",
                "vulnerable",
                "RSA modulus below 2048 bits is classically weak today",
                "Retire this key today; do not wait for a quantum computer.",
                "now",
            )
        if bits == 2048:
            return Verdict(
                "high",
                "vulnerable",
                "RSA-2048 is quantum-vulnerable and sits at the floor of current guidance",
                "Plan replacement. Pin rsa-sha2-512 in the meantime.",
                "2030",
            )
        return Verdict(
            "medium",
            "vulnerable",
            "Larger RSA is still broken by Shor's algorithm; size buys no quantum safety",
            "Replace during normal rotation; do not issue new long-lived RSA.",
            "2033",
        )

    if upper.startswith("ECDSA") or upper.startswith("ECDH"):
        if any(curve in upper for curve in ("P-192", "P-224", "NISTP192", "NISTP224")):
            return Verdict(
                "critical",
                "vulnerable",
                "Curve below 256 bits has no remaining security margin",
                "Retire this key today.",
                "now",
            )
        if "P-256" in upper or "NISTP256" in upper or "PRIME256V1" in upper:
            return Verdict(
                "high",
                "vulnerable",
                "Quantum-vulnerable; NIST IR 8547 deprecates it from 2030",
                "Move transport to a hybrid KEX now; reissue certificates on a PQC-ready CA.",
                "2030",
            )
        return Verdict(
            "medium",
            "vulnerable",
            "ECDSA P-384/P-521 is quantum-vulnerable; larger curves only delay the problem",
            "Replace during normal rotation.",
            "2033",
        )

    if upper.startswith("ED25519") or upper.startswith("ED448"):
        return Verdict(
            "medium",
            "vulnerable",
            "EdDSA is quantum-vulnerable but has no known classical weakness",
            "Keep for authentication short-term; pair it with an ML-KEM transport.",
            "2033",
        )

    if upper.startswith("X25519") or upper.startswith("X448"):
        return Verdict(
            "medium",
            "vulnerable",
            "Classical ECDH is quantum-vulnerable; hybrid KEX is the mitigation",
            "Enable mlkem768x25519-sha256 (or sntrup761x25519-sha512) in your SSH client.",
            "2030",
        )

    return Verdict(
        "unknown",
        "unknown",
        "Algorithm not recognised by this version of KeyLedger",
        "Inspect manually; open an issue if this is a real algorithm.",
        "",
    )


def classify_signature(signature_algorithm: str) -> Verdict:
    """Classify the signature algorithm of a certificate."""
    name = (signature_algorithm or "").upper()

    if "MD2" in name or "MD5" in name:
        return Verdict(
            "critical",
            "vulnerable",
            "MD2/MD5 signatures have been broken for two decades",
            "Reissue immediately; the certificate is not trustworthy.",
            "now",
        )
    if "SHA1" in name or "SHA-1" in name:
        return Verdict(
            "critical",
            "vulnerable",
            "SHA-1 signatures are rejected by every major trust store",
            "Reissue immediately.",
            "now",
        )
    if name.startswith("ML-DSA") or name.startswith("SLH-DSA"):
        return Verdict(
            "none", "ready", "Post-quantum signature algorithm", "No action.", "done"
        )
    return Verdict("medium", "vulnerable", "Classical signature algorithm", "", "2033")


def combine(first: Verdict, second: Verdict) -> Verdict:
    """Return the worse of two verdicts, keeping the more specific reason."""
    if risk_rank(first.risk) < risk_rank(second.risk):
        worst, other = first, second
    elif risk_rank(second.risk) < risk_rank(first.risk):
        worst, other = second, first
    else:
        worst, other = first, second

    if worst.risk == other.risk and not worst.reason:
        worst = other
    action = worst.action or other.action
    deadline = worst.deadline or other.deadline
    return Verdict(worst.risk, worst.pqc, worst.reason or other.reason, action, deadline)
