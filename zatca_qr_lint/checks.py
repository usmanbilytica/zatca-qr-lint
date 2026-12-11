"""Checks that run on one QR payload and return findings."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation

from .tlv import TAG_NAMES, TEXT_TAGS, DecodeError, Record, b64decode, parse

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
except Exception:  # optional dependency
    InvalidSignature = None
    hashes = serialization = ec = None


MAX_PAYLOAD_CHARS = 700  # ZATCA: "up to 700 characters"
REQUIRED_TAGS = (1, 2, 3, 4, 5)
PHASE2_TAGS = (6, 7, 8)
STANDARD_VAT_RATE = Decimal("0.15")
CENT = Decimal("0.01")

ERROR, WARNING, INFO = "error", "warning", "info"

_ARABIC_INDIC = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")
_ZATCA_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_PLAIN_AMOUNT = re.compile(r"^-?\d+(\.\d+)?$")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_ARABIC = re.compile(r"[؀-ۿ]")


@dataclass
class Finding:
    severity: str
    code: str
    message: str
    tag: int | None = None

    def as_dict(self) -> dict:
        d = {"severity": self.severity, "code": self.code, "message": self.message}
        if self.tag is not None:
            d["tag"] = self.tag
        return d


@dataclass
class Report:
    payload: str
    fields: dict = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)

    @property
    def errors(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == ERROR]

    @property
    def warnings(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == WARNING]

    @property
    def ok(self) -> bool:
        return not self.errors

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "fields": self.fields,
            "findings": [f.as_dict() for f in self.findings],
        }


def _looks_like_tlv(data: bytes) -> bool:
    try:
        recs = parse(data)
    except DecodeError:
        return False
    return bool(recs) and all(1 <= r.tag <= 9 for r in recs)


def _parse_char_lengths(data: bytes) -> list[tuple[int, int, int]] | None:
    """Re-read TLV assuming lengths were counted in characters, not bytes.

    Returns (tag, declared_length, byte_length) per record if that reading lines
    up cleanly into ZATCA tags in order, otherwise None.
    """
    out, i, last = [], 0, 0
    while i < len(data):
        if i + 2 > len(data):
            return None
        tag, count = data[i], data[i + 1]
        if not (last < tag <= 9):
            return None
        j, chars = i + 2, 0
        while chars < count:
            if j >= len(data):
                return None
            lead = data[j]
            width = 1 if lead < 0x80 else 2 if lead >> 5 == 0b110 else 3 if lead >> 4 == 0b1110 \
                else 4 if lead >> 3 == 0b11110 else 0
            if not width or j + width > len(data):
                return None
            j, chars = j + width, chars + 1
        try:
            data[i + 2 : j].decode("utf-8")
        except UnicodeDecodeError:
            return None
        out.append((tag, count, j - i - 2))
        i, last = j, tag
    return out


def _fix_mojibake(text: str) -> str | None:
    """Return the repaired text if ``text`` is UTF-8 that was decoded as Latin-1/CP1252."""
    for codec in ("latin-1", "cp1252"):
        try:
            repaired = text.encode(codec).decode("utf-8")
        except (UnicodeEncodeError, UnicodeDecodeError):
            continue
        if repaired != text and _ARABIC.search(repaired):
            return repaired
    return None


def _amount(rec: Record, report: Report) -> Decimal | None:
    value = (rec.text or "").strip()
    label = TAG_NAMES[rec.tag].replace("_", " ")
    if not _PLAIN_AMOUNT.match(value.translate(_ARABIC_INDIC)):
        report.findings.append(Finding(
            ERROR, "amount_format",
            f"{label.capitalize()} is {value!r}. Use a plain number such as 1108.90: "
            "no currency, thousands separators or spaces.", rec.tag))
        return None
    if value != value.translate(_ARABIC_INDIC):
        report.findings.append(Finding(
            ERROR, "arabic_digits",
            f"{label.capitalize()} uses Arabic-Indic digits ({value}). Use 0-9.", rec.tag))
    amount = Decimal(value.translate(_ARABIC_INDIC))
    if amount < 0:
        report.findings.append(Finding(
            WARNING, "negative_amount",
            f"{label.capitalize()} is negative ({value}). Credit notes normally carry "
            "positive amounts.", rec.tag))
    return amount


def _check_vat_number(rec: Record, report: Report) -> None:
    value = (rec.text or "").strip()
    digits = value.translate(_ARABIC_INDIC)
    if digits != value:
        report.findings.append(Finding(
            ERROR, "arabic_digits",
            f"VAT number uses Arabic-Indic digits ({value}). Use 0-9.", 2))
    if not (len(digits) == 15 and digits.isdigit()):
        report.findings.append(Finding(
            ERROR, "vat_number_format",
            f"VAT number {value!r} is not 15 digits.", 2))
    elif not (digits[0] == "3" and digits[-1] == "3"):
        report.findings.append(Finding(
            ERROR, "vat_number_format",
            f"VAT number {value} must start and end with 3.", 2))


def _check_timestamp(rec: Record, report: Report, now: datetime) -> None:
    value = (rec.text or "").strip()
    if _ZATCA_TIMESTAMP.match(value):
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    else:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            report.findings.append(Finding(
                ERROR, "timestamp_invalid",
                f"Timestamp {value!r} is not an ISO 8601 date and time.", 3))
            return
        report.findings.append(Finding(
            WARNING, "timestamp_format",
            f"Timestamp {value!r} is ISO 8601 but not the yyyy-MM-ddTHH:mm:ssZ form "
            "shown in ZATCA's guideline (for example 2022-03-13T14:40:40Z).", 3))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
    if parsed > now:
        report.findings.append(Finding(
            WARNING, "timestamp_future", f"Timestamp {value} is in the future.", 3))


def check(payload: str, now: datetime | None = None, verify_signature: bool = False) -> Report:
    """Run every check on one Base64 QR payload.

    ``verify_signature`` (optional, requires ``cryptography``) verifies the
    Phase 2 ECDSA signature (tag 7) against the public key (tag 8) over the
    invoice hash (tag 6). Missing ``cryptography`` is reported as an error.
    """
    now = now or datetime.now(timezone.utc)
    payload = (payload or "").strip()
    report = Report(payload=payload)
    add = report.findings.append

    compact = "".join(payload.split())
    if len(compact) > MAX_PAYLOAD_CHARS:
        add(Finding(ERROR, "too_long",
                    f"Payload is {len(compact)} characters; ZATCA allows up to {MAX_PAYLOAD_CHARS}."))

    # Mistake: the TLV bytes were written out as hex text instead of Base64.
    if _HEX.match(compact) and len(compact) % 2 == 0 and _looks_like_tlv(bytes.fromhex(compact)):
        add(Finding(ERROR, "hex_not_base64",
                    "Payload is hexadecimal text. Base64-encode the raw TLV bytes instead."))
        data = bytes.fromhex(compact)
    else:
        try:
            data = b64decode(compact)
        except DecodeError as exc:
            add(Finding(ERROR, exc.code, str(exc)))
            return report

    # Mistake: tag and length written as characters, then Base64 encoded.
    try:
        ascii_text = data.decode("ascii")
    except UnicodeDecodeError:
        ascii_text = ""
    if ascii_text and _HEX.match(ascii_text) and len(ascii_text) % 2 == 0 \
            and _looks_like_tlv(bytes.fromhex(ascii_text)):
        add(Finding(ERROR, "tlv_as_text",
                    "The Base64 holds TLV written as hex characters (for example '01' as "
                    "the two characters 0 and 1). Tag and length must be single binary bytes."))
        data = bytes.fromhex(ascii_text)

    try:
        records = parse(data)
        clean = all(1 <= r.tag <= 9 for r in records) and all(
            r.text is not None for r in records if r.tag in TEXT_TAGS)
    except DecodeError as exc:
        records, clean, error = None, False, exc
    if not clean:
        char_read = _parse_char_lengths(data)
        wrong = [(t, n, b) for t, n, b in (char_read or []) if n != b]
        if wrong:
            for tag, declared, actual in wrong:
                add(Finding(ERROR, "length_in_characters",
                            f"Tag {tag} ({TAG_NAMES[tag]}) declares length {declared}, the number "
                            f"of characters, but the value is {actual} UTF-8 bytes. Count the "
                            "length in bytes; Arabic letters take 2 bytes each.", tag))
            # Re-read with the correct lengths so the remaining checks still run.
            fixed, i = bytearray(), 0
            for tag, _, actual in char_read:
                fixed += bytes([tag, actual]) + data[i + 2 : i + 2 + actual]
                i += 2 + actual
            records = parse(bytes(fixed))
        elif records is None:
            add(Finding(ERROR, error.code, str(error)))
            return report

    seen: dict[int, Record] = {}
    last = 0
    for rec in records:
        if rec.tag in seen:
            add(Finding(ERROR, "duplicate_tag", f"Tag {rec.tag} appears more than once.", rec.tag))
        if rec.tag < last:
            add(Finding(WARNING, "tag_order", f"Tag {rec.tag} comes after tag {last}; keep tags in order.", rec.tag))
        last = max(last, rec.tag)
        if rec.tag not in TAG_NAMES:
            add(Finding(WARNING, "unknown_tag", f"Tag {rec.tag} is not defined by ZATCA.", rec.tag))
        seen.setdefault(rec.tag, rec)

    for tag, rec in seen.items():
        if tag in TEXT_TAGS:
            report.fields[rec.name] = rec.text if rec.text is not None else rec.raw.hex()
        elif tag in TAG_NAMES:
            report.fields[rec.name] = base64.b64encode(rec.raw).decode() if rec.text is None else rec.text

    for tag in REQUIRED_TAGS:
        if tag not in seen:
            add(Finding(ERROR, "missing_tag", f"Tag {tag} ({TAG_NAMES[tag]}) is missing.", tag))

    for tag in TEXT_TAGS & seen.keys():
        rec = seen[tag]
        if rec.text is None:
            add(Finding(ERROR, "not_utf8", f"Tag {tag} is not valid UTF-8 text.", tag))
        elif not rec.text.strip():
            add(Finding(ERROR, "empty_value", f"Tag {tag} ({rec.name}) is empty.", tag))

    usable = {t: r for t, r in seen.items() if r.text is not None and r.text.strip()}

    if 1 in usable:
        name = usable[1].text
        repaired = _fix_mojibake(name)
        if repaired:
            add(Finding(ERROR, "double_encoded",
                        f"Seller name looks like Arabic encoded twice (it starts "
                        f"\"{name[:8]}…\"; it should read \"{repaired}\"). "
                        "Encode the text as UTF-8 once.", 1))
        if name != name.strip():
            add(Finding(WARNING, "whitespace", "Seller name has leading or trailing spaces.", 1))

    if 2 in usable:
        _check_vat_number(usable[2], report)
    if 3 in usable:
        _check_timestamp(usable[3], report, now)

    total = _amount(usable[4], report) if 4 in usable else None
    vat = _amount(usable[5], report) if 5 in usable else None
    if total is not None and vat is not None and total >= 0 and vat >= 0:
        if vat > total:
            add(Finding(ERROR, "vat_exceeds_total",
                        f"VAT total {vat} is larger than the invoice total {total}. "
                        "Tag 4 is the total including VAT; tag 5 is the VAT.", 5))
        elif vat == 0:
            add(Finding(INFO, "zero_vat", "VAT total is 0 (zero-rated or exempt invoice?).", 5))
        else:
            expected = (total * STANDARD_VAT_RATE / (1 + STANDARD_VAT_RATE)).quantize(CENT, ROUND_HALF_UP)
            if abs(vat - expected) > CENT:
                swapped = (total * STANDARD_VAT_RATE).quantize(CENT, ROUND_HALF_UP)
                hint = (" Tag 4 may hold the amount before VAT; it should include VAT."
                        if abs(vat - swapped) <= CENT else
                        " This is fine if the invoice mixes zero-rated or exempt lines.")
                add(Finding(WARNING, "vat_rate",
                            f"VAT {vat} is not 15% of the VAT-inclusive total {total} "
                            f"(expected about {expected}).{hint}", 5))

    phase2 = [t for t in PHASE2_TAGS if t in seen]
    if phase2 and len(phase2) < len(PHASE2_TAGS):
        missing = ", ".join(str(t) for t in PHASE2_TAGS if t not in seen)
        add(Finding(ERROR, "phase2_incomplete",
                    f"Phase 2 tags are partly present; missing tag(s) {missing}."))
    digest = _check_hash(seen[6], report) if 6 in seen else None
    if verify_signature:
        _check_signature(seen, digest, report)
    if not phase2 and 9 not in seen:
        add(Finding(INFO, "phase1_only",
                    "Only Phase 1 tags (1-5). Phase 2 invoices also carry tags 6-8, "
                    "and simplified invoices tag 9."))
    return report


def _hash_bytes(rec: Record) -> bytes | None:
    """Return the 32-byte invoice hash from tag 6, accepting raw bytes or Base64 text."""
    if len(rec.raw) == 32:
        return rec.raw
    text = rec.text
    if text is not None:
        try:
            digest = base64.b64decode(text.strip(), validate=True)
        except (binascii.Error, ValueError):
            digest = None
        else:
            if len(digest) == 32:
                return digest
    return None


def _check_hash(rec: Record, report: Report) -> bytes | None:
    digest = _hash_bytes(rec)
    if digest is None:
        report.findings.append(Finding(
            WARNING, "hash_format",
            "Tag 6 should be the Base64 text of a 32-byte SHA-256 digest of the invoice XML.", 6))
    return digest


def _load_public_key(data: bytes, *, _depth: int = 0):
    """Load a DER/PEM EC public key (secp256k1). Returns (key, None) or (None, Finding)."""
    if ec is None or serialization is None:
        return None, Finding(ERROR, "crypto_unavailable",
                             "Signature verification needs the optional 'crypto' extra: "
                             "pip install 'zatca-qr-lint[crypto]'.")
    # Try DER SubjectPublicKeyInfo first (tag 8 is typically the X.509 SPKI / cert public key bytes).
    try:
        key = serialization.load_der_public_key(data)
        return key, None
    except Exception:
        pass
    # Raw SEC1 EC point (uncompressed 04||X||Y for secp256k1 = 65 bytes).
    if len(data) == 65 and data[:1] == b"\x04":
        try:
            key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), data)
            return key, None
        except Exception:
            pass
    # Some payloads may carry PEM text.
    if data.lstrip().startswith(b"-----BEGIN"):
        try:
            return serialization.load_pem_public_key(data), None
        except Exception:
            pass
    # Try as an X.509 certificate (some implementations put cert bytes in tag 8).
    try:
        from cryptography import x509
        cert = x509.load_der_x509_certificate(data)
        return cert.public_key(), None
    except Exception:
        pass
    try:
        from cryptography import x509
        cert = x509.load_pem_x509_certificate(data)
        return cert.public_key(), None
    except Exception:
        pass
    # Some payloads store base64 text of the key/cert as the TLV value.
    if _depth == 0:
        for candidate in (data.strip(),):
            try:
                decoded = base64.b64decode(candidate, validate=True)
            except Exception:
                continue
            if decoded and decoded != data:
                key, err = _load_public_key(decoded, _depth=1)
                if key is not None:
                    return key, None
    return None, Finding(ERROR, "public_key_invalid",
                         "Tag 8 is not a readable DER/PEM EC public key (or X.509 certificate).", 8)


def _raw_ecdsa_to_der(signature: bytes) -> bytes | None:
    """Convert raw r||s (64-byte) ECDSA signature to DER SEQUENCE."""
    if len(signature) != 64:
        return None
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")

    def enc_int(x: int) -> bytes:
        b = x.to_bytes((x.bit_length() + 8) // 8, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b

    body = enc_int(r) + enc_int(s)
    return b"\x30" + bytes([len(body)]) + body


def _verify_ecdsa(public_key, signature: bytes, digest: bytes) -> bool:
    """Verify tag 7 signature over tag 6 hash. Tries modes seen in ZATCA ecosystems.

    ZATCA specs state tag 6 is the SHA-256 invoice hash and tag 7 is an ECDSA
    signature (secp256k1). Implementations vary on whether the signature is over
    the raw digest bytes (Prehashed/SHA256) or over the digest value as a message.
    We accept a signature if any plausible mode verifies.
    """
    from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

    signatures = [signature]
    der = _raw_ecdsa_to_der(signature)
    if der and der != signature:
        signatures.append(der)

    candidates = []
    # Most direct: ECDSA over the 32-byte digest, prehashed with SHA-256.
    candidates.append((digest, ec.ECDSA(Prehashed(hashes.SHA256()))))
    # Some libs sign the digest bytes as a message (SHA256 applied again).
    candidates.append((digest, ec.ECDSA(hashes.SHA256())))
    # Some libs sign the base64 text of the hash (as bytes).
    b64 = base64.b64encode(digest)
    candidates.append((b64, ec.ECDSA(hashes.SHA256())))
    # And the base64 text without trailing newline.
    candidates.append((b64.strip(), ec.ECDSA(hashes.SHA256())))

    for sig in signatures:
        for msg, algo in candidates:
            try:
                public_key.verify(sig, msg, algo)
                return True
            except InvalidSignature:
                continue
            except Exception:
                # Wrong key type/curve/params or malformed signature for this attempt.
                continue
    return False


def _check_signature(seen: dict[int, Record], digest: bytes | None, report: Report) -> None:
    if 7 not in seen or 8 not in seen:
        present = [t for t in (6, 7, 8) if t in seen]
        missing = [t for t in (6, 7, 8) if t not in seen]
        # If none of the phase-2 signature tags are present, this is a Phase 1 QR;
        # verification was requested but there is nothing to verify.
        if not present:
            report.findings.append(Finding(
                WARNING, "signature_not_present",
                "Signature verification requested but tags 6-8 are not present (Phase 1 QR)."))
        else:
            report.findings.append(Finding(
                ERROR, "signature_incomplete",
                f"Cannot verify signature; missing tag(s) {', '.join(map(str, missing))}."))
        return
    if digest is None:
        missing_or_bad = "missing" if 6 not in seen else "not a valid 32-byte SHA-256 hash"
        report.findings.append(Finding(
            ERROR, "signature_incomplete" if 6 not in seen else "signature_invalid",
            f"Cannot verify signature because tag 6 is {missing_or_bad}.", 7))
        return

    key, err = _load_public_key(seen[8].raw)
    if err is not None:
        # crypto_unavailable is informational; key parse failure is an error.
        report.findings.append(err)
        return

    # Ensure it's an EC key on secp256k1 when possible.
    if ec is not None:
        try:
            curve = key.curve
            if not isinstance(curve, ec.SECP256K1):
                report.findings.append(Finding(
                    WARNING, "public_key_curve",
                    f"Tag 8 public key uses {curve.name}, expected secp256k1.", 8))
        except Exception:
            pass

    signature = seen[7].raw
    # Some encoders store tag 7 as base64 text; try decoding if raw doesn't verify.
    candidates = [signature]
    text = seen[7].text
    if text is not None:
        try:
            decoded = base64.b64decode(text.strip(), validate=True)
            if decoded and decoded != signature:
                candidates.append(decoded)
        except Exception:
            pass

    for sig in candidates:
        if _verify_ecdsa(key, sig, digest):
            report.findings.append(Finding(
                INFO, "signature_verified",
                "Tag 7 ECDSA signature verified against tag 8 public key over tag 6 hash.", 7))
            return

    report.findings.append(Finding(
        ERROR, "signature_invalid",
        "Tag 7 ECDSA signature does not verify against tag 8 public key over tag 6 hash.", 7))
