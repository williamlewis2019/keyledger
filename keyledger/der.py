"""Minimal DER decoder.

No third-party crypto libraries.  Only the pieces required to read X.509
certificates and PKCS#1/PKCS#8 key material are implemented.  Anything
unexpected raises :class:`DERError` so callers can degrade gracefully
instead of guessing.
"""

from __future__ import annotations

import datetime as _dt
from typing import NamedTuple

__all__ = [
    "DERError",
    "TLV",
    "read_tlv",
    "iter_tlv",
    "decode_oid",
    "decode_time",
    "decode_string",
]

# Universal tags we care about.
INTEGER = 0x02
BIT_STRING = 0x03
OCTET_STRING = 0x04
NULL = 0x05
OID = 0x06
UTF8_STRING = 0x0C
PRINTABLE_STRING = 0x13
TELETEX_STRING = 0x14
IA5_STRING = 0x16
UTC_TIME = 0x17
GENERALIZED_TIME = 0x18
VISIBLE_STRING = 0x1A
BMP_STRING = 0x1E
SEQUENCE = 0x10
SET = 0x11

_MAX_LEN_BYTES = 4


class DERError(ValueError):
    """Raised when a buffer is not valid DER or uses an unsupported form."""


class TLV(NamedTuple):
    """One decoded tag-length-value element."""

    tag: int
    """Tag number (low 5 bits, or the multi-byte form)."""

    cls: int
    """Class: 0=universal, 1=application, 2=context, 3=private."""

    constructed: bool
    value: bytes
    end: int
    """Offset of the first byte after this element."""

    @property
    def is_universal(self) -> bool:
        return self.cls == 0


def read_tlv(data: bytes, offset: int = 0) -> TLV:
    """Decode a single TLV starting at *offset*."""
    length = len(data)
    if offset >= length:
        raise DERError("unexpected end of data")

    first = data[offset]
    offset += 1
    cls = first >> 6
    constructed = bool(first & 0x20)
    tag = first & 0x1F

    if tag == 0x1F:  # high-tag-number form
        tag = 0
        while True:
            if offset >= length:
                raise DERError("truncated high-tag-number")
            byte = data[offset]
            offset += 1
            tag = (tag << 7) | (byte & 0x7F)
            if not byte & 0x80:
                break
            if tag > 0xFFFFFF:
                raise DERError("tag number too large")

    if offset >= length:
        raise DERError("truncated length")
    short = data[offset]
    offset += 1

    if short & 0x80:
        count = short & 0x7F
        if count == 0:
            raise DERError("indefinite length is not valid DER")
        if count > _MAX_LEN_BYTES:
            raise DERError("length field too large")
        if offset + count > length:
            raise DERError("truncated long-form length")
        value_len = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    else:
        value_len = short

    end = offset + value_len
    if end > length:
        raise DERError(
            "truncated value: want %d bytes at offset %d, have %d"
            % (value_len, offset, length - offset)
        )
    return TLV(tag, cls, constructed, data[offset:end], end)


def iter_tlv(data: bytes):
    """Yield every TLV in a concatenated buffer."""
    offset = 0
    while offset < len(data):
        element = read_tlv(data, offset)
        yield element
        offset = element.end


def decode_oid(value: bytes) -> str:
    """Decode an OBJECT IDENTIFIER value (without the tag/length)."""
    if not value:
        raise DERError("empty OID")
    first = value[0]
    if first < 80:
        head = (first // 40, first % 40)
    else:
        head = (2, first - 80)
    parts = list(head)
    acc = 0
    for byte in value[1:]:
        acc = (acc << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(acc)
            acc = 0
    if acc:
        raise DERError("truncated OID arc")
    return ".".join(str(p) for p in parts)


def decode_string(value: bytes, tag: int) -> str:
    """Decode the ASN.1 string types that appear in certificate names."""
    if tag == BMP_STRING:
        return value.decode("utf-16-be", errors="replace").strip()
    if tag in (UTF8_STRING,):
        return value.decode("utf-8", errors="replace").strip()
    if tag in (PRINTABLE_STRING, IA5_STRING, VISIBLE_STRING, TELETEX_STRING):
        return value.decode("latin-1", errors="replace").strip()
    return value.decode("utf-8", errors="replace").strip()


def decode_time(value: bytes, tag: int) -> _dt.datetime:
    """Decode UTCTime / GeneralizedTime into a naive UTC datetime."""
    text = value.decode("ascii", errors="replace").strip()
    if tag == UTC_TIME:
        if len(text) < 10:
            raise DERError("short UTCTime %r" % text)
        two = int(text[0:2])
        year = 1900 + two if two >= 50 else 2000 + two
        rest = text[2:]
    elif tag == GENERALIZED_TIME:
        if len(text) < 8:
            raise DERError("short GeneralizedTime %r" % text)
        year = int(text[0:4])
        rest = text[4:]
    else:
        raise DERError("not a time tag: 0x%02x" % tag)

    digits = "".join(ch for ch in rest if ch.isdigit())
    if len(digits) < 4:
        raise DERError("malformed time %r" % text)
    month = int(digits[0:2])
    day = int(digits[2:4])
    hour = int(digits[4:6]) if len(digits) >= 6 else 0
    minute = int(digits[6:8]) if len(digits) >= 8 else 0
    second = int(digits[8:10]) if len(digits) >= 10 else 0

    # Fractional seconds and timezone offsets are legal but rare here; a
    # trailing 'Z' means UTC.  Offsets other than Z are rejected rather than
    # silently mis-parsed.
    if "Z" not in text and ("+" in text or "-" in text):
        raise DERError("timezone-offset timestamps are not supported: %r" % text)

    try:
        return _dt.datetime(year, month, day, hour, minute, second)
    except ValueError as exc:
        raise DERError("invalid timestamp %r: %s" % (text, exc)) from exc
