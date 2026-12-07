"""Encode and decode the ZATCA e-invoice QR payload (Base64 of TLV records).

Each record is one byte for the tag, one byte for the length of the value in
UTF-8 bytes, then the value itself. Records follow each other with no padding
or separators, and the whole byte string is Base64 encoded.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

# Field names for the tags defined by ZATCA (Phase 1: 1-5, Phase 2: 6-9).
TAG_NAMES = {
    1: "seller_name",
    2: "vat_number",
    3: "timestamp",
    4: "invoice_total",
    5: "vat_total",
    6: "invoice_hash",
    7: "signature",
    8: "public_key",
    9: "zatca_stamp_signature",
}
NAME_TO_TAG = {v: k for k, v in TAG_NAMES.items()}

# Tags whose value is text. Tags 6-9 can hold raw bytes.
TEXT_TAGS = {1, 2, 3, 4, 5}


@dataclass
class Record:
    tag: int
    length: int
    raw: bytes

    @property
    def name(self) -> str:
        return TAG_NAMES.get(self.tag, f"tag_{self.tag}")

    @property
    def text(self) -> str | None:
        try:
            return self.raw.decode("utf-8")
        except UnicodeDecodeError:
            return None


class DecodeError(ValueError):
    """The payload is not valid Base64 TLV. ``code`` names the problem."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _value_bytes(value: str | bytes) -> bytes:
    return value if isinstance(value, bytes) else str(value).encode("utf-8")


def encode(fields: dict) -> str:
    """Build the Base64 QR payload.

    ``fields`` maps tag numbers or field names (``seller_name``, ``vat_number``,
    ``timestamp``, ``invoice_total``, ``vat_total`` ...) to values. Text is
    encoded as UTF-8 and the length is counted in bytes, which is what makes
    Arabic seller names come out right.
    """
    out = bytearray()
    items = []
    for key, value in fields.items():
        tag = key if isinstance(key, int) else NAME_TO_TAG[key]
        items.append((tag, value))
    for tag, value in sorted(items):
        data = _value_bytes(value)
        if not 1 <= tag <= 255:
            raise ValueError(f"tag {tag} does not fit in one byte")
        if len(data) > 255:
            raise ValueError(
                f"tag {tag} value is {len(data)} bytes; one-byte length allows at most 255"
            )
        out += bytes([tag, len(data)]) + data
    return base64.b64encode(bytes(out)).decode("ascii")


def b64decode(payload: str) -> bytes:
    cleaned = "".join(payload.split())
    if not cleaned:
        raise DecodeError("empty", "The QR payload is empty.")
    try:
        return base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError):
        pass
    # URL-safe alphabet or missing padding are common in exports.
    if not re.fullmatch(r"[A-Za-z0-9+/_-]+=*", cleaned):
        raise DecodeError("not_base64", "The QR payload is not valid Base64.")
    try:
        fixed = cleaned + "=" * (-len(cleaned) % 4)
        return base64.urlsafe_b64decode(fixed)
    except (binascii.Error, ValueError):
        raise DecodeError("not_base64", "The QR payload is not valid Base64.") from None


def parse(data: bytes) -> list[Record]:
    """Split TLV bytes into records. Raises DecodeError if they do not line up."""
    records: list[Record] = []
    i = 0
    while i < len(data):
        if i + 2 > len(data):
            raise DecodeError(
                "truncated",
                f"Payload ends in the middle of a record header at byte {i}.",
            )
        tag, length = data[i], data[i + 1]
        if tag == 0:
            raise DecodeError(
                "padding",
                f"Found a zero byte at position {i} where a tag should start. "
                "TLV records must not be padded or separated.",
            )
        end = i + 2 + length
        if end > len(data):
            raise DecodeError(
                "length_mismatch",
                f"Tag {tag} says its value is {length} bytes but only "
                f"{len(data) - i - 2} remain. Lengths are usually counted in "
                "characters instead of UTF-8 bytes (common with Arabic names).",
            )
        records.append(Record(tag, length, data[i + 2 : end]))
        i = end
    return records


def decode(payload: str) -> list[Record]:
    """Base64 payload to a list of records."""
    return parse(b64decode(payload))
