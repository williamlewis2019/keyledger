"""Filesystem discovery and inventory assembly."""

from __future__ import annotations

import base64
import datetime as _dt
import fnmatch
import os
import shutil
import subprocess
from pathlib import Path

from . import policy, sshkey, x509
from .model import Asset, Inventory, risk_rank

__all__ = [
    "default_roots",
    "scan",
    "ssh_transport",
    "MAX_FILE_BYTES",
]

MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_ENTRIES_PER_FILE = 5000

_PRIVATE_LABELS = (
    b"-----BEGIN OPENSSH PRIVATE KEY-----",
    b"-----BEGIN RSA PRIVATE KEY-----",
    b"-----BEGIN DSA PRIVATE KEY-----",
    b"-----BEGIN EC PRIVATE KEY-----",
    b"-----BEGIN PRIVATE KEY-----",
)

_UNSUPPORTED_SUFFIXES = {".p12", ".pfx", ".jks", ".keystore", ".bks"}


# ---------------------------------------------------------------------------
# Roots
# ---------------------------------------------------------------------------


def default_roots() -> list[Path]:
    home = Path.home()
    roots = [home / ".ssh", home / ".gnupg"]
    if os.name != "nt":
        roots.append(Path("/etc/ssl/certs"))
    return [root for root in roots if root.exists()]


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _read_head(path: Path, size: int = 8192) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(size)
    except OSError:
        return b""


def _classify_file(path: Path, head: bytes) -> str | None:
    name = path.name.lower()
    suffix = path.suffix.lower()

    if suffix in _UNSUPPORTED_SUFFIXES:
        return "unsupported"

    if name in ("known_hosts", "known_hosts.old", "known_hosts2"):
        return "known_hosts"
    if name in ("authorized_keys", "authorized_keys2"):
        return "authorized_keys"

    if any(label in head for label in _PRIVATE_LABELS):
        return "ssh_private"
    if b"-----BEGIN CERTIFICATE-----" in head or b"-----BEGIN TRUSTED CERTIFICATE-----" in head:
        return "x509"
    if b"-----BEGIN PUBLIC KEY-----" in head:
        return "spki"

    if suffix == ".pub":
        return "ssh_public"
    if suffix in (".crt", ".cer", ".cert", ".der", ".pem"):
        if head[:1] == b"\x30":
            return "x509"
        return "pem_unknown"

    if name.endswith(".pub") or name.startswith("id_"):
        return "ssh_public"
    return None


def _walk(root: Path, errors: list[tuple[str, str]]):
    if root.is_file():
        yield root
        return
    for directory, _dirnames, filenames in os.walk(root, followlinks=False):
        for filename in filenames:
            yield Path(directory) / filename


# ---------------------------------------------------------------------------
# per-kind parsers
# ---------------------------------------------------------------------------


def _assets_from_ssh_public(path: Path, lines: list[str], inventory: Inventory):
    source = "known_hosts" if path.name.startswith("known_hosts") else "public"
    for line in lines[:MAX_ENTRIES_PER_FILE]:
        try:
            if source == "known_hosts":
                key = sshkey.parse_known_hosts_line(line)
                kind = "known-host"
            else:
                key = sshkey.parse_public_line(line, source=source)
                kind = "ssh-public"
        except sshkey.SSHError:
            continue
        if key is None:
            continue
        inventory.assets.append(_asset_from_ssh(path, key, kind))


def _asset_from_ssh(path: Path, key: sshkey.SSHKey, kind: str) -> Asset:
    verdict = policy.classify_key(key.algorithm, key.bits)
    meta = dict(key.extra)
    meta["key_type"] = key.key_type
    meta["fingerprint_sha256"] = key.fingerprint
    if key.encrypted:
        meta["cipher"] = key.cipher
        meta["kdf"] = key.kdf
    if kind == "known-host":
        meta["trust"] = "pinned host key"

    return Asset(
        path=str(path),
        kind=kind,
        algorithm=key.algorithm,
        bits=key.bits,
        fingerprint=key.fingerprint,
        comment=key.comment,
        encrypted=key.encrypted,
        risk=verdict.risk,
        pqc=verdict.pqc,
        reason=verdict.reason,
        action=verdict.action,
        meta={**meta, "deadline": verdict.deadline},
    )


def _assets_from_certificates(path: Path, data: bytes, inventory: Inventory):
    certificates = x509.load_certificates(data)
    if not certificates:
        inventory.errors.append((str(path), "no decodable certificate found"))
        return

    if len(certificates) > 1:
        inventory.assets.append(_asset_from_bundle(path, certificates))
        return

    inventory.assets.append(_asset_from_cert(path, certificates[0]))


# Directories that belong to the OS, a package manager, or a runtime.  You
# cannot rotate what is in them; the vendor does.  Matched against the
# *directory*, never the filename -- a project is perfectly free to call its
# own bundle "ca-bundle.crt".
_INHERITED_DIRS = (
    "ssl/certs",
    "ssl/cert",
    "ca-certificates",
    "/etc/pki",
    "java/jre",
    "java/jdk",
    "node_modules",
    "site-packages",
    "dist-packages",
    "mozilla",
    "nssdb",
    "/usr/share/ca",
    "/usr/local/share/ca",
)


def _is_inherited(path: Path) -> bool:
    parent = str(path.parent).replace("\\", "/").lower() + "/"
    return any(marker in parent for marker in _INHERITED_DIRS)


def _asset_from_bundle(path: Path, certificates: list[x509.Certificate]) -> Asset:
    """A CA bundle is one inventory line, not four hundred."""
    key_verdict = policy.classify_key(
        certificates[0].public_algorithm, certificates[0].public_bits
    )
    worst = key_verdict
    algorithms = {}
    for certificate in certificates:
        key_verdict = policy.classify_key(
            certificate.public_algorithm, certificate.public_bits
        )
        sig_verdict = policy.classify_signature(certificate.signature_algorithm)
        worst = policy.combine(worst, policy.combine(key_verdict, sig_verdict))
        algorithms[certificate.public_algorithm] = (
            algorithms.get(certificate.public_algorithm, 0) + 1
        )

    summary = ", ".join(
        "%s x%d" % (name, count) for name, count in sorted(algorithms.items())
    )
    return Asset(
        path=str(path),
        kind="x509-bundle",
        algorithm="bundle",
        bits=None,
        risk=worst.risk,
        pqc=worst.pqc,
        scope="inherited" if _is_inherited(path) else "owned",
        reason=worst.reason,
        action=worst.action,
        meta={
            "certificates": len(certificates),
            "algorithms": algorithms,
            "summary": summary,
            "deadline": worst.deadline,
        },
    )


def _asset_from_cert(path: Path, certificate: x509.Certificate) -> Asset:
    key_verdict = policy.classify_key(
        certificate.public_algorithm, certificate.public_bits
    )
    sig_verdict = policy.classify_signature(certificate.signature_algorithm)
    verdict = policy.combine(key_verdict, sig_verdict)

    reason = verdict.reason
    if certificate.is_ca:
        reason += "; CA certificate (signing authority)"

    return Asset(
        path=str(path),
        kind="x509",
        algorithm=certificate.public_algorithm,
        bits=certificate.public_bits,
        fingerprint=certificate.fingerprint,
        comment=certificate.common_name,
        expires=certificate.not_after,
        risk=verdict.risk,
        pqc=verdict.pqc,
        scope="inherited" if _is_inherited(path) else "owned",
        reason=reason,
        action=verdict.action,
        meta={
            "subject": certificate.subject,
            "issuer": certificate.issuer,
            "signature_algorithm": certificate.signature_algorithm,
            "serial": certificate.serial,
            "is_ca": certificate.is_ca,
            "not_before": certificate.not_before.isoformat()
            if certificate.not_before
            else None,
            "deadline": verdict.deadline,
        },
    )


def _assets_from_spki(path: Path, data: bytes, inventory: Inventory):
    from . import der

    try:
        text = data.decode("ascii", errors="replace")
        start = text.index("-----BEGIN PUBLIC KEY-----")
        body_start = text.index("\n", start) + 1
        end = text.index("-----END PUBLIC KEY-----", body_start)
        raw = base64.b64decode("".join(text[body_start:end].split()))
        outer = der.read_tlv(raw, 0)
        items = list(der.iter_tlv(outer.value))
        alg_items = list(der.iter_tlv(items[0].value))
        oid = der.decode_oid(alg_items[0].value)
        algorithm = x509.PUBLIC_KEY_ALGORITHMS.get(oid, oid)
        bits = None
        if algorithm.startswith("RSA"):
            key_bits = der.read_tlv(items[1].value, 0)
            modulus = int.from_bytes(list(der.iter_tlv(key_bits.value))[0].value, "big")
            bits = modulus.bit_length()
        verdict = policy.classify_key(algorithm, bits)
        inventory.assets.append(
            Asset(
                path=str(path),
                kind="spki",
                algorithm=algorithm,
                bits=bits,
                risk=verdict.risk,
                pqc=verdict.pqc,
                reason=verdict.reason,
                action=verdict.action,
                meta={"deadline": verdict.deadline},
            )
        )
    except (ValueError, IndexError, OSError) as exc:
        inventory.errors.append((str(path), "unreadable SubjectPublicKeyInfo: %s" % exc))


# ---------------------------------------------------------------------------
# GPG
# ---------------------------------------------------------------------------


GPG_ALGORITHMS = {
    "1": "RSA",
    "2": "RSA-E",
    "3": "RSA-S",
    "16": "Elgamal",
    "17": "DSA",
    "18": "ECDH",
    "19": "ECDSA",
    "22": "EdDSA",
}


def _scan_gpg(inventory: Inventory):
    binary = shutil.which("gpg") or shutil.which("gpg2")
    if not binary:
        inventory.notes.append("gpg not found; skipped OpenPGP keyring")
        return

    try:
        result = subprocess.run(
            [binary, "--batch", "--no-tty", "--with-colons", "--list-keys"],
            capture_output=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        inventory.errors.append(("gpg", "listing failed: %s" % exc))
        return

    if result.returncode != 0 and not result.stdout:
        inventory.notes.append("gpg keyring empty or unreadable")
        return

    output = result.stdout.decode("utf-8", errors="replace")
    pending_fingerprint = ""
    seen = 0

    for line in output.splitlines():
        fields = line.split(":")
        if len(fields) < 5:
            continue
        record = fields[0]
        if record == "fpr":
            if len(fields) > 9:
                pending_fingerprint = fields[9]
            continue
        if record not in ("pub", "sub", "sec", "ssb"):
            continue

        bits_text = fields[2] if len(fields) > 2 else ""
        algo_number = fields[3] if len(fields) > 3 else ""
        algorithm = GPG_ALGORITHMS.get(algo_number, "unknown(%s)" % algo_number)
        try:
            bits = int(bits_text) if bits_text else None
        except ValueError:
            bits = None

        expires = None
        if len(fields) > 6 and fields[6].strip():
            try:
                expires = _dt.datetime.fromtimestamp(int(fields[6]))
            except (ValueError, OSError):
                expires = None

        verdict = policy.classify_key(algorithm, bits)
        meta = {
            "record": record,
            "algorithm_id": algo_number,
            "deadline": verdict.deadline,
        }
        if record in ("sub", "ssb"):
            meta["role"] = "subkey"

        inventory.assets.append(
            Asset(
                path="gpg:keyring",
                kind="gpg",
                algorithm=algorithm,
                bits=bits,
                fingerprint=pending_fingerprint,
                expires=expires,
                risk=verdict.risk,
                pqc=verdict.pqc,
                reason=verdict.reason,
                action=verdict.action,
                meta=meta,
            )
        )
        seen += 1
        if record in ("pub", "sec"):
            pending_fingerprint = ""

    if seen == 0:
        inventory.notes.append("gpg keyring contains no public keys")


# ---------------------------------------------------------------------------
# public entry point
# ---------------------------------------------------------------------------


def _matches_exclude(path: Path, patterns: list[str]) -> bool:
    """Substring or glob match against the path and its name."""
    if not patterns:
        return False
    text = str(path).replace("\\", "/")
    name = path.name
    for pattern in patterns:
        candidate = pattern.replace("\\", "/")
        if fnmatch.fnmatch(name, candidate) or fnmatch.fnmatch(text, candidate):
            return True
        if candidate in text:
            return True
    return False


def scan(
    roots: list[Path] | None = None,
    max_file_bytes: int = MAX_FILE_BYTES,
    include_gpg: bool = True,
    exclude: list[str] | None = None,
) -> Inventory:
    inventory = Inventory()
    exclude = exclude or []
    explicit = roots is not None
    roots = roots if roots else default_roots()
    # Accept str as well as Path: the CLI converts, but a library caller
    # passing a string is the most natural thing in the world.
    roots = [root if isinstance(root, Path) else Path(root) for root in roots]

    # The OpenPGP keyring is machine-level, not path-level: only include it on
    # a default scan, never when the caller named specific paths.
    if include_gpg and not explicit:
        _scan_gpg(inventory)

    seen_paths: set[str] = set()

    for root in roots:
        if not root.exists():
            inventory.errors.append((str(root), "path does not exist"))
            continue
        for path in _walk(root, inventory.errors):
            resolved = str(path)
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)

            if _matches_exclude(path, exclude):
                inventory.excluded += 1
                continue

            try:
                size = path.stat().st_size
            except OSError as exc:
                inventory.errors.append((resolved, "stat failed: %s" % exc))
                continue
            if size > max_file_bytes:
                inventory.notes.append("skipped %s (%d bytes, over limit)" % (resolved, size))
                continue

            inventory.scanned_files += 1
            head = _read_head(path)
            kind = _classify_file(path, head)
            if kind is None:
                continue
            if kind == "unsupported":
                inventory.notes.append("unsupported keystore format: %s" % resolved)
                continue

            # Skip the gpg keyring binary; the gpg subprocess already covered it.
            if path.name in ("pubring.kbx", "secring.gpg", "trustdb.gpg"):
                continue

            try:
                _dispatch(path, kind, inventory)
            except (OSError, ValueError, UnicodeDecodeError) as exc:
                inventory.errors.append((resolved, "%s: %s" % (type(exc).__name__, exc)))

    inventory.assets = _dedupe(inventory.assets)
    inventory.assets.sort(key=lambda asset: asset.sort_key())
    return inventory


#: When the same key shows up in several places, the most actionable location
#: wins: a private key can be rotated, an authorized_keys entry can be removed,
#: a pinned host key can be re-pinned.
_KIND_PRIORITY = {
    "ssh-private": 0,
    "x509": 1,
    "spki": 2,
    "ssh-public": 3,
    "authorized_keys": 4,
    "known-host": 5,
    "gpg": 6,
}


def _dedupe(assets: list[Asset]) -> list[Asset]:
    """Collapse the same key appearing in more than one place.

    One Ed25519 key is one thing to migrate, even when it is simultaneously a
    private key, a pinned host key, and an authorized_keys entry.  Counting it
    three times would weight that key three times in the readiness score and
    inflate the asset count.  The surviving entry keeps the highest-priority
    kind and records the other locations in ``meta["also_at"]``.
    """
    by_fingerprint: dict[str, Asset] = {}
    ordered: list[Asset] = []

    for asset in assets:
        if not asset.fingerprint:
            ordered.append(asset)
            continue

        existing = by_fingerprint.get(asset.fingerprint)
        if existing is None:
            by_fingerprint[asset.fingerprint] = asset
            ordered.append(asset)
            continue

        # A known_hosts entry records the identity of a *remote* party, so it
        # is never the same asset as a local key -- even when the fingerprint
        # matches, which only means the remote host is this machine.  Keeping
        # them apart costs a duplicate line; merging them would silently drop
        # a trust pin the reader needs to see.
        if "known-host" in (existing.kind, asset.kind) and existing.kind != asset.kind:
            ordered.append(asset)
            continue

        keep, drop = existing, asset
        if _KIND_PRIORITY.get(drop.kind, 99) < _KIND_PRIORITY.get(keep.kind, 99):
            keep, drop = asset, existing
            # Replace in place so ordering is stable.
            ordered[ordered.index(existing)] = keep
            by_fingerprint[asset.fingerprint] = keep

        also = keep.meta.setdefault("also_at", [])
        also.append({"path": drop.path, "kind": drop.kind})
        # Never let collapsing hide a worse verdict.
        if risk_rank(drop.risk) < risk_rank(keep.risk):
            keep.risk = drop.risk
            keep.pqc = drop.pqc
            keep.reason = drop.reason
            keep.action = drop.action

    return ordered


def _dispatch(path: Path, kind: str, inventory: Inventory):
    if kind in ("ssh_public", "known_hosts", "authorized_keys"):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            inventory.errors.append((str(path), "read failed: %s" % exc))
            return
        _assets_from_ssh_public(path, text.splitlines(), inventory)
        return

    if kind == "ssh_private":
        data = path.read_bytes()
        key = sshkey.parse_private_key(data, str(path))
        inventory.assets.append(_asset_from_ssh(path, key, "ssh-private"))
        return

    if kind == "x509":
        data = path.read_bytes()
        _assets_from_certificates(path, data, inventory)
        return

    if kind == "spki":
        _assets_from_spki(path, path.read_bytes(), inventory)
        return

    if kind == "pem_unknown":
        data = path.read_bytes()
        if b"-----BEGIN" in data:
            inventory.notes.append("unrecognised PEM block: %s" % path)
        elif data.strip():
            inventory.notes.append("no PEM block in %s" % path)
        else:
            inventory.notes.append("empty file skipped: %s" % path)
        return


# ---------------------------------------------------------------------------
# Transport readiness (SSH only -- certificates have no equivalent knob)
# ---------------------------------------------------------------------------


_LEGACY_KEX = ("diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1")


def _run(binary: str, args: list[str], timeout: int = 10):
    try:
        return subprocess.run(
            [binary] + args, capture_output=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None


def ssh_transport() -> dict:
    """Report the SSH client's *effective* key-exchange configuration.

    ``ssh -Q kex`` lists everything the build supports, which overstates
    readiness.  ``ssh -G localhost`` prints the order the client would actually
    negotiate, after config files are applied -- that is the honest answer.
    """
    binary = shutil.which("ssh")
    if not binary:
        return {"available": False, "reason": "ssh client not found"}

    supported_result = _run(binary, ["-Q", "kex"])
    supported = (
        {
            line.strip()
            for line in supported_result.stdout.decode("utf-8", "replace").splitlines()
            if line.strip()
        }
        if supported_result
        else set()
    )

    effective: list[str] = []
    config_result = _run(binary, ["-G", "localhost"])
    if config_result and config_result.returncode == 0:
        for line in config_result.stdout.decode("utf-8", "replace").splitlines():
            if line.lower().startswith("kexalgorithms "):
                effective = line.split(None, 1)[1].strip().split(",")
                break

    source = "effective config"
    if not effective:
        effective = sorted(supported)
        source = "build support (no config available)"

    pqc = [name for name in effective if any(m in name.lower() for m in sshkey.PQC_KEX_MARKERS)]
    # Prefer the X25519 hybrid: it needs no NIST curve.
    pqc.sort(key=lambda name: (0 if "x25519" in name.lower() else 1, name))

    version = ""
    version_result = _run(binary, ["-V"])
    if version_result:
        version = (version_result.stderr or version_result.stdout).decode(
            "utf-8", "replace"
        ).strip()

    return {
        "available": True,
        "version": version,
        "effective_source": source,
        "kex_count": len(effective),
        "pqc_kex": pqc,
        "ready": bool(pqc),
        "weak": [name for name in effective if name in _LEGACY_KEX],
    }
