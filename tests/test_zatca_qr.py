import base64
import csv
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from zatca_qr_lint import check, decode, encode
from zatca_qr_lint.cli import main

NOW = datetime(2026, 12, 7, tzinfo=timezone.utc)
EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def payload(**over):
    fields = {
        "seller_name": "Bilytica",
        "vat_number": "310122393500003",
        "timestamp": "2026-11-30T10:15:00Z",
        "invoice_total": "115.00",
        "vat_total": "15.00",
    }
    fields.update(over)
    return encode(fields)


def codes(p):
    return {f.code for f in check(p, now=NOW).findings}


def raw_tlv(items):
    out = b""
    for tag, value in items:
        b = value.encode() if isinstance(value, str) else value
        out += bytes([tag, len(b)]) + b
    return out


# --- encoding -----------------------------------------------------------

def test_matches_zatca_guideline_worked_example():
    # Section 6.2 of ZATCA's E-invoicing Detailed Technical Guideline.
    p = encode({
        "seller_name": "Ahmed Mohamed AL Ahmady",
        "vat_number": "301121971500003",
        "timestamp": "2022-03-13T14:40:40Z",
        "invoice_total": "1108.90",
        "vat_total": "144.90",
    })
    assert p.startswith("ARdBaG1lZCBNb2hhbWVkIEFMIEFobWFkeQIPMzAxMTIxOTcxNTAwMDAzAxQy")


def test_arabic_length_is_counted_in_bytes():
    p = payload(seller_name="شركة")
    rec = decode(p)[0]
    assert rec.length == 8 and rec.text == "شركة"


def test_round_trip_and_tag_order():
    p = encode({5: "15.00", 1: "A", 2: "310122393500003", 3: "2026-11-30T10:15:00Z", 4: "115.00"})
    assert [r.tag for r in decode(p)] == [1, 2, 3, 4, 5]


def test_value_too_long_for_one_byte_length():
    with pytest.raises(ValueError):
        encode({1: "x" * 256})


# --- clean payloads -----------------------------------------------------

def test_clean_payload_passes():
    rep = check(payload(), now=NOW)
    assert rep.ok and not rep.warnings
    assert rep.fields["seller_name"] == "Bilytica"
    assert codes(payload()) == {"phase1_only"}


def test_arabic_seller_passes():
    assert check(payload(seller_name="شركة بيليتيكا للحلول"), now=NOW).ok


def test_whitespace_and_url_safe_payload_accepted():
    p = payload(seller_name="??>>")  # produces '+' and '/' in standard Base64
    messy = p.replace("+", "-").replace("/", "_").rstrip("=")
    assert check(messy[:10] + "\n" + messy[10:], now=NOW).ok


# --- the mistakes -------------------------------------------------------

def test_length_counted_in_characters():
    name = "مؤسسة الريان"
    data = bytes([1, len(name)]) + name.encode() + raw_tlv(
        [(2, "310122393500003"), (3, "2026-11-30T10:15:00Z"), (4, "115.00"), (5, "15.00")])
    rep = check(base64.b64encode(data).decode(), now=NOW)
    found = [f for f in rep.findings if f.code == "length_in_characters"]
    assert len(found) == 1 and found[0].tag == 1
    assert rep.fields["seller_name"] == name  # other checks still ran on the repaired read
    assert "vat_number_format" not in {f.code for f in rep.findings}


def test_tlv_written_as_hex_text_then_base64():
    inner = raw_tlv([(1, "A"), (2, "310122393500003"), (3, "2026-11-30T10:15:00Z"),
                     (4, "115.00"), (5, "15.00")])
    assert "tlv_as_text" in codes(base64.b64encode(inner.hex().encode()).decode())


def test_hex_instead_of_base64():
    inner = base64.b64decode(payload())
    assert "hex_not_base64" in codes(inner.hex())


def test_double_encoded_arabic():
    moj = "شركة النخبة".encode().decode("latin-1")
    rep = check(payload(seller_name=moj), now=NOW)
    f = next(f for f in rep.findings if f.code == "double_encoded")
    assert "شركة النخبة" in f.message


@pytest.mark.parametrize("vat, code", [
    ("30012345670000", "vat_number_format"),   # 14 digits
    ("123456789123456", "vat_number_format"),  # does not start and end with 3
    ("٣١٠١٢٢٣٩٣٥٠٠٠٠٣", "arabic_digits"),
])
def test_vat_number(vat, code):
    assert code in codes(payload(vat_number=vat))


def test_timestamp_rules():
    assert "timestamp_invalid" in codes(payload(timestamp="30/11/2026 14:05"))
    assert "timestamp_format" in codes(payload(timestamp="2026-11-30T16:45:00+03:00"))
    assert "timestamp_future" in codes(payload(timestamp="2027-01-01T00:00:00Z"))


def test_amount_format():
    assert "amount_format" in codes(payload(invoice_total="SAR 2,300.00", vat_total="300.00"))


def test_vat_exceeds_total():
    assert "vat_exceeds_total" in codes(payload(invoice_total="15.00", vat_total="115.00"))


def test_total_before_vat_hint():
    rep = check(payload(invoice_total="100.00", vat_total="15.00"), now=NOW)
    f = next(f for f in rep.findings if f.code == "vat_rate")
    assert f.severity == "warning" and "before VAT" in f.message


def test_zero_vat_is_only_info():
    rep = check(payload(invoice_total="80.00", vat_total="0.00"), now=NOW)
    assert rep.ok and "zero_vat" in {f.code for f in rep.findings}


def test_missing_and_duplicate_tags():
    data = raw_tlv([(1, "A"), (1, "B"), (2, "310122393500003")])
    c = codes(base64.b64encode(data).decode())
    assert {"duplicate_tag", "missing_tag"} <= c


def test_padding_between_records():
    data = raw_tlv([(1, "A")]) + b"\x00" + raw_tlv([(2, "310122393500003")])
    assert "padding" in codes(base64.b64encode(data).decode())


def test_not_base64():
    assert "not_base64" in codes("this is not base64!!")


def test_too_long():
    assert "too_long" in codes(payload(seller_name="x" * 255) + "A" * 400)


def test_phase2_partial_and_hash():
    digest = base64.b64encode(b"\x01" * 32).decode()
    full = encode({1: "A", 2: "310122393500003", 3: "2026-11-30T10:15:00Z", 4: "115.00",
                   5: "15.00", 6: digest, 7: "sig", 8: b"\x30\x56"})
    assert check(full, now=NOW).ok and "phase1_only" not in codes(full)
    partial = encode({1: "A", 2: "310122393500003", 3: "2026-11-30T10:15:00Z", 4: "115.00",
                      5: "15.00", 6: "not-a-hash"})
    assert {"phase2_incomplete", "hash_format"} <= codes(partial)


# --- CLI ----------------------------------------------------------------

def test_cli_check_exit_codes(capsys):
    assert main(["check", payload()]) == 0
    assert main(["check", payload(vat_number="1")]) == 1
    assert main(["check", payload(invoice_total="100.00"), "--fail-on", "warning"]) == 1


def test_cli_scan_example(capsys):
    assert main(["scan", str(EXAMPLES / "invoices.csv"), "--id-column", "invoice_no", "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["invoices"] == 12 and out["failed"] == 7
    by_id = {r["id"]: r for r in out["results"]}
    assert by_id["INV-1001"]["ok"] and not by_id["INV-1003"]["ok"]


def test_cli_scan_guesses_column(tmp_path, capsys):
    f = tmp_path / "x.csv"
    with f.open("w", newline="") as fh:
        csv.writer(fh).writerows([["no", "QR"], ["1", payload()]])
    assert main(["scan", str(f)]) == 0
    assert "1 passed" in capsys.readouterr().out


def test_cli_encode(capsys):
    main(["encode", "--seller", "Bilytica", "--vat-number", "310122393500003",
          "--timestamp", "2026-11-30T10:15:00Z", "--total", "115.00", "--vat", "15.00"])
    assert capsys.readouterr().out.strip() == payload()


# --- signature verification (Phase 2) -----------------------------------

def _signed_payload(*, tamper_sig=False, tamper_hash=False, prehashed=True, sig_as_b64_text=False):
    crypto = pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    priv = ec.generate_private_key(ec.SECP256K1())
    pub = priv.public_key()
    pub_der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    digest = b"\x11" * 32
    if prehashed:
        sig = priv.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    else:
        sig = priv.sign(digest, ec.ECDSA(hashes.SHA256()))
    if tamper_sig:
        sig = sig[:-1] + bytes([sig[-1] ^ 0xFF])
    hash_bytes = b"\x22" * 32 if tamper_hash else digest
    sig_value = base64.b64encode(sig).decode() if sig_as_b64_text else sig
    return encode({
        "seller_name": "Bilytica",
        "vat_number": "310122393500003",
        "timestamp": "2026-11-30T10:15:00Z",
        "invoice_total": "115.00",
        "vat_total": "15.00",
        "invoice_hash": base64.b64encode(hash_bytes).decode(),
        "signature": sig_value,
        "public_key": pub_der,
    })


def test_signature_verified_prehashed():
    pytest.importorskip("cryptography")
    rep = check(_signed_payload(prehashed=True), now=NOW, verify_signature=True)
    assert rep.ok
    assert "signature_verified" in {f.code for f in rep.findings}


def test_signature_verified_non_prehashed_mode():
    pytest.importorskip("cryptography")
    rep = check(_signed_payload(prehashed=False), now=NOW, verify_signature=True)
    assert rep.ok
    assert "signature_verified" in {f.code for f in rep.findings}


def test_signature_verified_when_signature_tag_is_base64_text():
    pytest.importorskip("cryptography")
    rep = check(_signed_payload(prehashed=True, sig_as_b64_text=True), now=NOW, verify_signature=True)
    assert rep.ok
    assert "signature_verified" in {f.code for f in rep.findings}


def test_signature_invalid():
    pytest.importorskip("cryptography")
    rep = check(_signed_payload(tamper_sig=True), now=NOW, verify_signature=True)
    assert not rep.ok
    assert "signature_invalid" in {f.code for f in rep.findings}


def test_signature_invalid_when_hash_mismatch():
    pytest.importorskip("cryptography")
    rep = check(_signed_payload(tamper_hash=True), now=NOW, verify_signature=True)
    assert not rep.ok
    assert "signature_invalid" in {f.code for f in rep.findings}


def test_verify_signature_missing_crypto(monkeypatch):
    import zatca_qr_lint.checks as checks_mod
    monkeypatch.setattr(checks_mod, "ec", None)
    monkeypatch.setattr(checks_mod, "serialization", None)
    monkeypatch.setattr(checks_mod, "hashes", None)
    monkeypatch.setattr(checks_mod, "InvalidSignature", None)
    # use a payload that has tags 6-8 syntactically fine
    p = _signed_payload()
    rep = check(p, now=NOW, verify_signature=True)
    by_code = {f.code: f for f in rep.findings}
    assert "crypto_unavailable" in by_code
    assert by_code["crypto_unavailable"].severity == "error"
    assert "signature_invalid" not in by_code
    assert not rep.ok


def test_verify_signature_bad_public_key():
    pytest.importorskip("cryptography")
    digest = base64.b64encode(b"\x11" * 32).decode()
    p = encode({1:"A",2:"310122393500003",3:"2026-11-30T10:15:00Z",4:"115.00",5:"15.00",
                6:digest, 7:b"bad", 8:b"not-a-key"})
    rep = check(p, now=NOW, verify_signature=True)
    assert "public_key_invalid" in {f.code for f in rep.findings}
    assert not rep.ok


def test_cli_verify_signature_flag(capsys):
    pytest.importorskip("cryptography")
    p = _signed_payload()
    assert main(["check", "--verify-signature", "--info", p]) == 0
    out = capsys.readouterr().out
    assert "signature_verified" in out


def test_verify_signature_on_phase1_payload_warns():
    # No tags 6-8: verification requested but nothing to verify.
    rep = check(payload(), now=NOW, verify_signature=True)
    codes = {f.code for f in rep.findings}
    assert "signature_not_present" in codes
    assert "signature_invalid" not in codes


def test_signature_verified_with_raw_sec1_public_key():
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    priv = ec.generate_private_key(ec.SECP256K1())
    pub = priv.public_key()
    pub_raw = pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    digest = b"\x33" * 32
    sig = priv.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    p = encode({
        "seller_name": "Bilytica", "vat_number": "310122393500003",
        "timestamp": "2026-11-30T10:15:00Z", "invoice_total": "115.00", "vat_total": "15.00",
        "invoice_hash": base64.b64encode(digest).decode(), "signature": sig, "public_key": pub_raw,
    })
    rep = check(p, now=NOW, verify_signature=True)
    assert rep.ok
    assert "signature_verified" in {f.code for f in rep.findings}


def test_signature_verified_with_raw_r_s_signature():
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    priv = ec.generate_private_key(ec.SECP256K1())
    pub = priv.public_key()
    pub_der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    digest = b"\x44" * 32
    der_sig = priv.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = utils.decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    p = encode({
        "seller_name": "Bilytica", "vat_number": "310122393500003",
        "timestamp": "2026-11-30T10:15:00Z", "invoice_total": "115.00", "vat_total": "15.00",
        "invoice_hash": base64.b64encode(digest).decode(), "signature": raw_sig, "public_key": pub_der,
    })
    rep = check(p, now=NOW, verify_signature=True)
    assert rep.ok
    assert "signature_verified" in {f.code for f in rep.findings}

