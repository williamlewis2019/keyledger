"""X.509 certificate reader.

Extracts exactly what a migration inventory needs: subject, issuer, validity,
public-key algorithm and size, signature algorithm, and the CA flag.  It does
*not* verify chains or signatures -- that is a different job (and a different
product).
"""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import re
from dataclasses import dataclass, field

from . import der  # noqa: F401  (re-exported for callers that catch der.DERError)
from .der import (
    BIT_STRING,
    INTEGER,
    OID,
    SEQUENCE,
    TLV,
    DERError,
    decode_oid,
    decode_string,
    decode_time,
    iter_tlv,
    read_tlv,
)

__all__ = [
    "Certificate",
    "X509Error",
    "parse_certificate",
    "load_certificates",
    "algorithm_name",
    "curve_name",
    "SIG_ALGORITHMS",
    "PUBLIC_KEY_ALGORITHMS",
    "CURVES",
]

BOOLEAN = 0x01  # re-exported for readability below


class X509Error(ValueError):
    """Raised when a certificate cannot be decoded."""


# ---------------------------------------------------------------------------
# OID tables
# ---------------------------------------------------------------------------

PUBLIC_KEY_ALGORITHMS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "ECDSA",
    "1.2.840.10040.4.1": "DSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    # NIST post-quantum standards (FIPS 203/204/205)
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
    "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
    "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
    "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
    "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
    "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
}

SIG_ALGORITHMS = {
    "1.2.840.113549.1.1.2": "MD2-RSA",
    "1.2.840.113549.1.1.4": "MD5-RSA",
    "1.2.840.113549.1.1.5": "SHA1-RSA",
    "1.2.840.113549.1.1.11": "SHA256-RSA",
    "1.2.840.113549.1.1.12": "SHA384-RSA",
    "1.2.840.113549.1.1.13": "SHA512-RSA",
    "1.2.840.113549.1.1.14": "SHA224-RSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.1": "ECDSA-SHA1",
    "1.2.840.10045.4.3.1": "ECDSA-SHA224",
    "1.2.840.10045.4.3.2": "ECDSA-SHA256",
    "1.2.840.10045.4.3.3": "ECDSA-SHA384",
    "1.2.840.10045.4.3.4": "ECDSA-SHA512",
    "1.2.840.10040.4.3": "DSA-SHA1",
    "2.16.840.1.101.3.4.3.1": "DSA-SHA224",
    "2.16.840.1.101.3.4.3.2": "DSA-SHA256",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
    "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
    "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
    "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
    "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
    "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
}

CURVES = {
    "1.2.840.10045.3.1.7": ("P-256", 256),
    "1.3.132.0.34": ("P-384", 384),
    "1.3.132.0.35": ("P-521", 521),
    "1.2.840.10045.3.1.1": ("P-192", 192),
    "1.3.132.0.33": ("P-224", 224),
    "1.3.132.0.10": ("secp256k1", 256),
    "1.2.840.10040.4.1": ("DSA", None),
}

PEM_CERT_RE = re.compile(
    rb"-----BEGIN (?:X509 |TRUSTED )?CERTIFICATE-----(.+?)-----END (?:X509 |TRUSTED )?CERTIFICATE-----",
    re.DOTALL,
)


def algorithm_name(oid: str, table) -> str:
    return table.get(oid, oid)


def curve_name(oid: str):
    return CURVES.get(oid)


@dataclass
class Certificate:
    version: int = 1
    serial: str = ""
    subject: str = ""
    issuer: str = ""
    common_name: str = ""
    not_before: _dt.datetime | None = None
    not_after: _dt.datetime | None = None
    public_algorithm: str = ""
    public_bits: int | None = None
    signature_algorithm: str = ""
    is_ca: bool = False
    fingerprint: str = ""
    pem: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def days_left(self) -> int | None:
        if self.not_after is None:
            return None
        # not_after is naive UTC; compare against naive UTC, never local time.
        now = _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None)
        return (self.not_after - now).days

    @property
    def expired(self) -> bool:
        return self.days_left is not None and self.days_left < 0


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------


def _expect(element: TLV, tag: int, what: str) -> TLV:
    """Assert the tag and return the element, so callers read ``.value`` once."""
    if element.tag != tag or element.cls != 0:
        raise X509Error("%s: expected tag 0x%02x, got 0x%02x" % (what, tag, element.tag))
    return element


def _parse_name(value: bytes) -> tuple[str, str]:
    """Return (display name, common name) from an X.501 Name."""
    parts: list[str] = []
    common = ""
    for rdn in iter_tlv(value):  # SET
        for attribute in iter_tlv(rdn.value):  # SEQUENCE
            items = list(iter_tlv(attribute.value))
            if len(items) < 2:
                continue
            oid = decode_oid(items[0].value)
            text = decode_string(items[1].value, items[1].tag)
            short = {
                "2.5.4.3": "CN",
                "2.5.4.6": "C",
                "2.5.4.7": "L",
                "2.5.4.8": "ST",
                "2.5.4.10": "O",
                "2.5.4.11": "OU",
                "1.2.840.113549.1.9.1": "emailAddress",
            }.get(oid, oid)
            if short == "CN" and not common:
                common = text
            parts.append("%s=%s" % (short, text))
    return ", ".join(reversed(parts)), common


def _parse_algorithm_identifier(value: bytes) -> tuple[str, TLV | None]:
    """Return (algorithm OID, parameters element or None).

    The parameters are returned as a whole TLV, not a bare value: for EC keys
    the parameter *is* an OID and the tag is what identifies it.
    """
    items = list(iter_tlv(value))
    if not items:
        raise X509Error("empty AlgorithmIdentifier")
    oid = decode_oid(_expect(items[0], OID, "algorithm").value)
    return oid, (items[1] if len(items) > 1 else None)


def _rsa_bits(bit_string: bytes) -> int:
    if not bit_string:
        raise X509Error("empty BIT STRING")
    unused = bit_string[0]
    body = bit_string[1:]
    if unused != 0:
        raise X509Error("unexpected unused bits in RSA key")
    sequence = read_tlv(body, 0)
    items = list(iter_tlv(sequence.value))
    if not items:
        raise X509Error("empty RSAPublicKey")
    modulus = int.from_bytes(items[0].value, "big")
    if modulus <= 0:
        raise X509Error("non-positive RSA modulus")
    return modulus.bit_length()


def _ec_bits(bit_string: bytes) -> int | None:
    if not bit_string:
        return None
    point = bit_string[1:]
    if not point:
        return None
    if point[0] == 0x04 and len(point) % 2 == 1:
        return (len(point) - 1) * 4
    if point[0] in (0x02, 0x03):
        return (len(point) - 1) * 8
    return None


def _dsa_bits(params: TLV | None) -> int | None:
    """Key size of a DSA key, in the same sense OpenSSL reports it.

    DSAParams ::= SEQUENCE { p INTEGER, q INTEGER, g INTEGER }

    ``q`` is the subgroup order (160/224/256 bits); ``p`` is the modulus and is
    what every other tool calls the key size.  Reporting ``q`` would tell the
    reader a 2048-bit key is 224 bits.
    """
    if params is None:
        return None
    try:
        items = list(iter_tlv(params.value))
        if len(items) >= 1:
            p = int.from_bytes(items[0].value, "big")
            if p > 0:
                return p.bit_length()
    except DERError:
        return None
    return None


def parse_certificate(der_bytes: bytes, pem: str = "") -> Certificate:
    """Parse one DER-encoded X.509 certificate."""
    outer = read_tlv(der_bytes, 0)
    _expect(outer, SEQUENCE, "Certificate")
    parts = list(iter_tlv(outer.value))
    if len(parts) < 3:
        raise X509Error("Certificate needs 3 elements, got %d" % len(parts))

    tbs, signature_alg, _signature = parts[0], parts[1], parts[2]
    _expect(tbs, SEQUENCE, "TBSCertificate")

    cert = Certificate()
    cert.signature_algorithm = algorithm_name(
        _parse_algorithm_identifier(signature_alg.value)[0], SIG_ALGORITHMS
    )
    cert.fingerprint = hashlib.sha256(der_bytes).hexdigest()

    fields = list(iter_tlv(tbs.value))
    index = 0

    # version [0] EXPLICIT Version DEFAULT v1
    if fields and fields[0].cls == 2 and fields[0].tag == 0:
        version_value = list(iter_tlv(fields[0].value))
        if version_value:
            cert.version = int.from_bytes(version_value[0].value, "big") + 1
        index = 1

    if index >= len(fields):
        raise X509Error("truncated TBSCertificate")

    cert.serial = format(
        int.from_bytes(_expect(fields[index], INTEGER, "serial").value, "big"), "X"
    )
    index += 1

    if index >= len(fields):
        raise X509Error("truncated TBSCertificate")
    index += 1  # inner signature AlgorithmIdentifier (same as outer)

    if index + 2 >= len(fields):
        raise X509Error("truncated TBSCertificate")

    cert.issuer, _ = _parse_name(_expect(fields[index], SEQUENCE, "issuer").value)
    index += 1

    validity = _expect(fields[index], SEQUENCE, "validity")
    index += 1
    times = list(iter_tlv(validity.value))
    if len(times) < 2:
        raise X509Error("validity needs 2 timestamps")
    cert.not_before = decode_time(times[0].value, times[0].tag)
    cert.not_after = decode_time(times[1].value, times[1].tag)

    cert.subject, cert.common_name = _parse_name(
        _expect(fields[index], SEQUENCE, "subject").value
    )
    index += 1

    spki = _expect(fields[index], SEQUENCE, "subjectPublicKeyInfo")
    index += 1
    spki_parts = list(iter_tlv(spki.value))
    if len(spki_parts) < 2:
        raise X509Error("truncated SubjectPublicKeyInfo")
    key_oid, key_params = _parse_algorithm_identifier(spki_parts[0].value)
    key_bits = _expect(spki_parts[1], BIT_STRING, "subjectPublicKey").value

    cert.public_algorithm = algorithm_name(key_oid, PUBLIC_KEY_ALGORITHMS)

    if cert.public_algorithm.startswith("RSA"):
        cert.public_bits = _rsa_bits(key_bits)
    elif cert.public_algorithm == "ECDSA":
        curve_oid = ""
        if key_params is not None and key_params.tag == OID and key_params.cls == 0:
            try:
                curve_oid = decode_oid(key_params.value)
            except DERError:
                curve_oid = ""
        named = curve_name(curve_oid)
        if named:
            cert.public_algorithm = "ECDSA %s" % named[0]
            cert.public_bits = named[1]
        else:
            cert.public_algorithm = "ECDSA"
            cert.public_bits = _ec_bits(key_bits)
    elif cert.public_algorithm == "DSA":
        cert.public_bits = _dsa_bits(key_params)
    elif cert.public_algorithm.startswith("Ed"):
        # Ed25519 keys are 32 bytes, Ed448 keys are 57 bytes (456 bits).
        # Report the curve's name-value (448), which is what every other tool
        # prints; 456 is the encoded length, not the key size.
        cert.public_bits = 256 if cert.public_algorithm == "Ed25519" else 448
    elif cert.public_algorithm == "X25519":
        cert.public_bits = 256
    elif cert.public_algorithm == "X448":
        cert.public_bits = 448

    # Extensions: look for basicConstraints CA:TRUE
    for element in fields[index:]:
        if element.cls == 2 and element.tag == 3:  # extensions [3] EXPLICIT
            try:
                cert.is_ca = _has_ca_flag(element.value)
            except (DERError, X509Error):
                cert.is_ca = False
            break

    if pem:
        cert.pem = pem
    return cert


def _has_ca_flag(extensions_wrapper: bytes) -> bool:
    inner = read_tlv(extensions_wrapper, 0)
    for extension in iter_tlv(inner.value):
        items = list(iter_tlv(extension.value))
        if not items:
            continue
        oid = decode_oid(items[0].value)
        if oid != "2.5.29.19":  # basicConstraints
            continue
        for item in items[1:]:
            if item.tag == 0x04:  # OCTET STRING
                node = read_tlv(item.value, 0)
                for child in iter_tlv(node.value):
                    if child.tag == BOOLEAN and child.value and child.value[0] != 0:
                        return True
    return False


def load_certificates(data: bytes) -> list[Certificate]:
    """Parse every certificate found in *data* (PEM bundle or single DER)."""
    pem_matches = list(PEM_CERT_RE.finditer(data))
    if pem_matches:
        certificates = []
        for match in pem_matches:
            body = b"".join(match.group(1).split())
            try:
                raw = base64.b64decode(body, validate=True)
            except (ValueError, base64.binascii.Error):
                continue
            try:
                certificates.append(
                    parse_certificate(
                        raw, pem=match.group(0).decode("ascii", errors="replace")
                    )
                )
            except (DERError, X509Error):
                continue
        return certificates

    if data[:1] == b"\x30":
        try:
            return [parse_certificate(data)]
        except (DERError, X509Error):
            return []
    return []
