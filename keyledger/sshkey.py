"""SSH key reader.

Handles the OpenSSH wire format directly, so no ``ssh-keygen`` subprocess is
needed and no passphrase is ever requested.

The trick that makes encrypted private keys readable without decryption:
the ``openssh-key-v1`` container stores the *public* half in plaintext.
We read the container header, note the cipher and KDF, and take the public
blob.  We never touch the encrypted private section.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass, field

__all__ = [
    "SSHKey",
    "SSHError",
    "parse_public_blob",
    "parse_public_line",
    "parse_private_key",
    "parse_known_hosts_line",
    "fingerprint",
    "KEY_TYPES",
]

OPENSSH_MAGIC = b"openssh-key-v1\x00"

# Wire-format key type -> (display algorithm, bits resolver)
KEY_TYPES = {
    "ssh-rsa": "RSA",
    "ssh-dss": "DSA",
    "ssh-ed25519": "Ed25519",
    "ssh-ed448": "Ed448",
    "ecdsa-sha2-nistp256": "ECDSA P-256",
    "ecdsa-sha2-nistp384": "ECDSA P-384",
    "ecdsa-sha2-nistp521": "ECDSA P-521",
    "sk-ssh-ed25519@openssh.com": "Ed25519-SK",
    "sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA P-256-SK",
}

# Hybrid / post-quantum KEX names that OpenSSH advertises today.
PQC_KEX_MARKERS = ("mlkem", "sntrup")

EC_CURVE_BITS = {
    "nistp256": 256,
    "nistp384": 384,
    "nistp521": 521,
}


class SSHError(ValueError):
    """Raised when SSH key material cannot be decoded."""


@dataclass
class SSHKey:
    key_type: str = ""
    algorithm: str = ""
    bits: int | None = None
    comment: str = ""
    fingerprint: str = ""
    blob: bytes = b""
    encrypted: bool = False
    cipher: str = ""
    kdf: str = ""
    source: str = "public"  # "public" | "private"
    extra: dict = field(default_factory=dict)


# ---------------------------------------------------------------------------
# OpenSSH wire primitives
# ---------------------------------------------------------------------------


def _read_uint32(buf: bytes, offset: int) -> tuple[int, int]:
    if offset + 4 > len(buf):
        raise SSHError("truncated uint32")
    return int.from_bytes(buf[offset : offset + 4], "big"), offset + 4


def _read_string(buf: bytes, offset: int) -> tuple[bytes, int]:
    length, offset = _read_uint32(buf, offset)
    if length > len(buf) - offset:
        raise SSHError("truncated string: want %d bytes" % length)
    return buf[offset : offset + length], offset + length


def _read_mpint(buf: bytes, offset: int, signed: bool = False) -> tuple[int, int]:
    raw, offset = _read_string(buf, offset)
    value = int.from_bytes(raw, "big", signed=False)
    if signed and raw and raw[0] & 0x80:
        raise SSHError("negative mpint is not a valid key parameter")
    return value, offset


# ---------------------------------------------------------------------------
# Public key blobs
# ---------------------------------------------------------------------------


def parse_public_blob(blob: bytes) -> SSHKey:
    """Decode an SSH public key blob (the base64 payload)."""
    key_type_raw, offset = _read_string(blob, 0)
    try:
        key_type = key_type_raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise SSHError("non-ASCII key type") from exc

    if not key_type:
        raise SSHError("empty key type")

    key = SSHKey(key_type=key_type, blob=blob, fingerprint=fingerprint(blob))
    key.algorithm = KEY_TYPES.get(key_type, key_type)

    if key_type == "ssh-rsa":
        exponent, offset = _read_mpint(blob, offset)
        modulus, offset = _read_mpint(blob, offset)
        if modulus <= 0:
            raise SSHError("invalid RSA modulus")
        key.bits = modulus.bit_length()
        key.extra["exponent"] = exponent
    elif key_type == "ssh-dss":
        for _ in range(4):
            _, offset = _read_mpint(blob, offset)
        key.bits = 1024
    elif key_type in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com") or key_type == "ssh-ed448":
        public, offset = _read_string(blob, offset)
        key.bits = len(public) * 8
    elif key_type.startswith("ecdsa-sha2-"):
        curve_raw, offset = _read_string(blob, offset)
        point, offset = _read_string(blob, offset)
        try:
            curve = curve_raw.decode("ascii")
        except UnicodeDecodeError:
            curve = ""
        key.bits = EC_CURVE_BITS.get(curve)
        if key.bits is None and point[:1] == b"\x04" and len(point) % 2 == 1:
            key.bits = (len(point) - 1) * 4
        key.extra["curve"] = curve
        key.extra["point_bytes"] = len(point)
    else:
        key.bits = None

    return key


def parse_public_line(line: str, source: str = "public") -> SSHKey:
    """Decode one public-key line, tolerating ``authorized_keys`` options.

    An ``authorized_keys`` entry frequently looks like::

        command="/usr/bin/backup --fast",no-pty,from="10.0.0.0/8" ssh-ed25519 AAAA... backup@host

    Splitting on the first two fields would hand ``command="..."`` to the
    base64 decoder and drop the line.  Instead we scan for the first adjacent
    pair where a plausible key type is followed by a blob that actually
    decodes to that same key type.  Option values that contain spaces are
    harmless: none of those fragments look like a key type, so the scan
    steps over them.
    """
    text = line.strip()
    if not text or text.startswith("#"):
        raise SSHError("blank or comment line")

    tokens = text.split()
    if len(tokens) < 2:
        raise SSHError("not a public key line")

    # Drop a known_hosts / authorized_keys marker such as @cert-authority.
    if tokens[0].startswith("@"):
        tokens = tokens[1:]

    start = _find_key_pair(tokens)
    if start is None:
        raise SSHError("no decodable key in line")

    key_type = tokens[start]
    payload = tokens[start + 1]
    try:
        blob = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SSHError("invalid base64 payload") from exc

    key = parse_public_blob(blob)
    if key.key_type != key_type:
        key.extra["declared_type"] = key_type
    remainder = tokens[start + 2 :]
    if remainder:
        key.comment = " ".join(remainder).strip()
    key.source = source
    return key


def _looks_like_key_type(token: str) -> bool:
    if token in KEY_TYPES:
        return True
    # Forward-compatible: accept unknown ssh-*/ecdsa-*/sk-* names rather than
    # discarding a key we simply have not seen yet.
    return token.startswith(("ssh-", "ecdsa-", "sk-"))


def _find_key_pair(tokens: list[str]) -> int | None:
    """Index of the token that starts ``<key-type> <base64>``."""
    for index in range(len(tokens) - 1):
        if not _looks_like_key_type(tokens[index]):
            continue
        try:
            blob = base64.b64decode(tokens[index + 1], validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            key = parse_public_blob(blob)
        except SSHError:
            continue
        if key.key_type == tokens[index]:
            return index
    return None


def fingerprint(blob: bytes) -> str:
    digest = hashlib.sha256(blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


# ---------------------------------------------------------------------------
# Private keys
# ---------------------------------------------------------------------------


def _pem_body(data: bytes) -> bytes:
    """Strip a PEM armour block and return the decoded binary body."""
    try:
        start = data.index(b"-----BEGIN")
        body_start = data.index(b"\n", start) + 1
        end = data.index(b"-----END", body_start)
        return base64.b64decode(b"".join(data[body_start:end].split()))
    except (ValueError, binascii.Error) as exc:
        raise SSHError("unrecognised PEM key format") from exc


def parse_private_key(data: bytes, path: str = "") -> SSHKey:
    """Read a private key *without* decrypting it.

    Returns the public half plus the cipher/KDF that protect the private half.
    """
    if b"ENCRYPTED" in data[:200]:
        return SSHKey(encrypted=True, source="private", extra={"path": path})

    raw = _pem_body(data)
    if raw.startswith(OPENSSH_MAGIC):
        return _parse_openssh_private_raw(raw, path)
    return _parse_pkcs_private(raw, path)


def _parse_pkcs_private(raw: bytes, path: str) -> SSHKey:
    """PKCS#1 RSAPrivateKey or PKCS#8 PrivateKeyInfo."""
    from . import der  # local import keeps the module dependency one-way

    try:
        outer = der.read_tlv(raw, 0)
        items = list(der.iter_tlv(outer.value))
    except der.DERError as exc:
        raise SSHError("unreadable key structure: %s" % exc) from exc

    # PKCS#1 RSAPrivateKey ::= SEQUENCE { version, n, e, d, ... }
    if items and items[0].tag == der.INTEGER and len(items) >= 3:
        modulus = int.from_bytes(items[1].value, "big")
        if modulus.bit_length() >= 512:
            return SSHKey(
                key_type="ssh-rsa",
                algorithm="RSA",
                bits=modulus.bit_length(),
                source="private",
                extra={"path": path, "format": "PKCS#1"},
            )

    # PKCS#8 PrivateKeyInfo ::= SEQUENCE { version, AlgorithmIdentifier, OCTET STRING }
    if len(items) >= 3 and items[1].tag == der.SEQUENCE:
        algorithm_items = list(der.iter_tlv(items[1].value))
        oid = der.decode_oid(algorithm_items[0].value)
        algorithm = {
            "1.2.840.113549.1.1.1": "RSA",
            "1.2.840.10045.2.1": "ECDSA",
            "1.3.101.112": "Ed25519",
            "1.3.101.113": "Ed448",
            "1.2.840.10040.4.1": "DSA",
        }.get(oid, oid)

        bits = None
        if algorithm == "RSA":
            try:
                inner = der.read_tlv(items[2].value, 0)
                modulus = int.from_bytes(list(der.iter_tlv(inner.value))[1].value, "big")
                bits = modulus.bit_length()
            except (der.DERError, IndexError):
                bits = None
        elif algorithm == "ECDSA":
            curves = {
                "1.2.840.10045.3.1.7": ("P-256", 256),
                "1.3.132.0.34": ("P-384", 384),
                "1.3.132.0.35": ("P-521", 521),
            }
            curve = ""
            if len(algorithm_items) > 1 and algorithm_items[1].tag == der.OID:
                curve_oid = der.decode_oid(algorithm_items[1].value)
                curve, bits = curves.get(curve_oid, ("", None))
            algorithm = "ECDSA %s" % curve if curve else "ECDSA"
        elif algorithm == "Ed25519":
            bits = 256
        elif algorithm == "Ed448":
            bits = 448  # curve name-value; 456 is the encoded byte length

        return SSHKey(
            key_type="",
            algorithm=algorithm,
            bits=bits,
            source="private",
            extra={"path": path, "format": "PKCS#8"},
        )

    raise SSHError("unsupported PEM key format")


def _parse_openssh_private(data: bytes, path: str = "") -> SSHKey:
    """Parse a PEM-armoured openssh-key-v1 file."""
    return _parse_openssh_private_raw(_pem_body(data), path)


def _parse_openssh_private_raw(raw: bytes, path: str) -> SSHKey:
    if not raw.startswith(OPENSSH_MAGIC):
        raise SSHError("missing openssh-key-v1 magic")

    offset = len(OPENSSH_MAGIC)
    cipher_raw, offset = _read_string(raw, offset)
    kdf_raw, offset = _read_string(raw, offset)
    kdf_options, offset = _read_string(raw, offset)
    count, offset = _read_uint32(raw, offset)

    cipher = cipher_raw.decode("ascii", errors="replace")
    kdf = kdf_raw.decode("ascii", errors="replace")
    encrypted = cipher not in ("none", "")

    if count == 0 or count > 64:
        raise SSHError("implausible key count %d" % count)

    # The public key blobs are stored in the clear even when the private half
    # is encrypted.  This is what lets us report the algorithm without a
    # passphrase.
    blobs = []
    for _ in range(count):
        blob, offset = _read_string(raw, offset)
        blobs.append(blob)

    if not blobs:
        raise SSHError("no public key in container")

    key = parse_public_blob(blobs[0])
    key.source = "private"
    key.encrypted = encrypted
    key.cipher = cipher
    key.kdf = kdf
    key.extra.update(
        {
            "path": path,
            "format": "openssh-key-v1",
            "kdf_rounds": _kdf_rounds(kdf_options) if kdf == "bcrypt" else None,
            "key_count": count,
        }
    )

    if not encrypted:
        # Recover the embedded comment from the unencrypted private section.
        comment = _read_embedded_comment(raw, offset, count)
        if comment:
            key.comment = comment
    return key


def _kdf_rounds(options: bytes) -> int | None:
    try:
        _, offset = _read_string(options, 0)  # salt
        rounds, _ = _read_uint32(options, offset)
        return rounds
    except SSHError:
        return None


def _read_embedded_comment(raw: bytes, offset: int, count: int) -> str:
    """Only possible when the private section is unencrypted.

    Layout per PROTOCOL.key::

        string  encrypted          <-- the whole private section, length-prefixed
            uint32 checkint1
            uint32 checkint2
            string keytype
            string publickey
            string privatekey
            string comment      <-- what we want
    """
    try:
        if offset >= len(raw):
            return ""
        section, _ = _read_string(raw, offset)

        check1, cursor = _read_uint32(section, 0)
        check2, cursor = _read_uint32(section, cursor)
        if check1 != check2:
            return ""

        _key_type, cursor = _read_string(section, cursor)
        _public, cursor = _read_string(section, cursor)
        _private, cursor = _read_string(section, cursor)
        comment_raw, cursor = _read_string(section, cursor)
        return comment_raw.decode("utf-8", errors="replace").strip()
    except (SSHError, UnicodeDecodeError):
        return ""


# ---------------------------------------------------------------------------
# known_hosts
# ---------------------------------------------------------------------------


def parse_known_hosts_line(line: str) -> SSHKey | None:
    """Decode one known_hosts entry, skipping hashed-host markers."""
    text = line.strip()
    if not text or text.startswith("#"):
        return None

    fields = text.split()
    if len(fields) >= 3 and fields[0] in ("@cert-authority", "@revoked"):
        fields = fields[1:]
    if len(fields) < 3:
        return None

    hosts, key_type, payload = fields[0], fields[1], fields[2]
    try:
        blob = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError):
        return None

    try:
        key = parse_public_blob(blob)
    except SSHError:
        return None

    if key.key_type != key_type:
        key.extra["declared_type"] = key_type
    key.source = "known_hosts"
    key.extra["hosts"] = hosts
    key.extra["hashed_hosts"] = bool(hosts.startswith("|1|"))
    return key
