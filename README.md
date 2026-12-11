# zatca-qr-lint

**Check Saudi e-invoice QR codes for the mistakes that make them fail, before your customers or ZATCA find them.**

[![tests](https://github.com/usmanbilytica/zatca-qr-lint/actions/workflows/tests.yml/badge.svg)](https://github.com/usmanbilytica/zatca-qr-lint/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

Every invoice issued in Saudi Arabia carries a QR code. Inside it is a Base64 string of TLV records (seller name, VAT number, timestamp, total and VAT, plus the cryptographic fields in Phase 2), and ZATCA's VAT app reads it when a buyer scans the invoice.

There are dozens of libraries that **generate** this code. Very few tell you whether the codes already printed on your invoices are **right**. When they're wrong, it's usually not the library. It's the ERP export, a POS plugin, a template someone edited, or Arabic text that went through one system too many.

`zatca-qr-lint` reads the payloads you already have and tells you what's wrong in plain language:

```text
$ zatca-qr check AQVaYXRjYQIPMTIzNDU2Nzg5MTIzNDU2AxQyMDIxLTEyLTAxVDE0OjAwOjA5WgQGMTAwLjAwBQUxNS4wMA==

  seller_name            Zatca
  vat_number             123456789123456
  timestamp              2021-12-01T14:00:09Z
  invoice_total          100.00
  vat_total              15.00

  ✗ error [tag 2] vat_number_format: VAT number 123456789123456 must start and end with 3.
  ! warning [tag 5] vat_rate: VAT 15.00 is not 15% of the VAT-inclusive total 100.00 (expected about 13.04). Tag 4 may hold the amount before VAT; it should include VAT.

  FAIL: 1 error(s), 1 warning(s)
```

That payload is a sample that has been copied into many tutorials. It uses a placeholder VAT number and puts the amount **before** VAT in the field that should hold the total **including** VAT.

## Quick start

```bash
pip install git+https://github.com/usmanbilytica/zatca-qr-lint
zatca-qr scan examples/invoices.csv --id-column invoice_no
```

```text
invoices.csv: 12 invoice QR codes checked in column 'qr_code'
5 passed, 7 failed

| Issue | Severity | Invoices |
|---|---|---|
| length_in_characters | error | 1 |
| vat_number_format | error | 1 |
| vat_rate | warning | 1 |
| tlv_as_text | error | 1 |
| double_encoded | error | 1 |
| timestamp_invalid | error | 1 |
| amount_format | error | 1 |
| timestamp_format | warning | 1 |
| arabic_digits | error | 1 |

- INV-1003: length_in_characters: Tag 1 (seller_name) declares length 20, the number of characters, but the value is 38 UTF-8 bytes. Count the length in bytes; Arabic letters take 2 bytes each.
- INV-1004: vat_number_format: VAT number '30012345670000' is not 15 digits.
- INV-1006: tlv_as_text: The Base64 holds TLV written as hex characters (for example '01' as the two characters 0 and 1). Tag and length must be single binary bytes.
- INV-1007: double_encoded: Seller name looks like Arabic encoded twice (it starts "Ø´Ø±ÙØ©…"; it should read "شركة النخبة"). Encode the text as UTF-8 once.
- INV-1008: timestamp_invalid: Timestamp '30/11/2026 14:05' is not an ISO 8601 date and time.
- INV-1009: amount_format: Invoice total is 'SAR 2,300.00'. Use a plain number such as 1108.90: no currency, thousands separators or spaces.
- INV-1012: arabic_digits: VAT number uses Arabic-Indic digits (٣١٠١٢٢٣٩٣٥٠٠٠٠٣). Use 0-9.
```

Export the QR column from your ERP or POS as CSV (or TSV), point `scan` at it, and you get a summary you can hand to whoever owns the invoicing integration. The QR column is found automatically if it's called `qr`, `qr_code`, `qrcode` or `zatca_qr`; otherwise pass `--column`.

The exit code is `1` when any invoice fails, so the same command works as a CI check on fixture files or as a nightly job on yesterday's invoices. Add `--fail-on warning` to be strict and `--json` for machine-readable output.

## What it checks

ZATCA's *E-invoicing Detailed Technical Guideline* (section 6) defines the format and lists the common mistakes. Each one is a check here, along with the data-quality problems we see most often in real exports.

| Check | Severity | What it catches |
|---|---|---|
| `length_in_characters` | error | Length byte counts **characters** instead of UTF-8 **bytes**. The classic Arabic seller-name bug: it works in English and breaks in Arabic |
| `tlv_as_text` / `hex_not_base64` | error | Tag and length written as the characters `"01"` instead of the byte `0x01`, or hex where Base64 was expected |
| `padding`, `length_mismatch`, `truncated` | error | Separators, padding or cut-off data between TLV records |
| `double_encoded` | error | Arabic that was encoded twice and shows as `Ø´Ø±Ù…`. The fix is printed for you |
| `missing_tag`, `duplicate_tag`, `empty_value` | error | Tags 1 to 5 must each appear once and hold a value |
| `vat_number_format` | error | VAT registration number must be 15 digits, starting and ending with 3 |
| `arabic_digits` | error | `٣١٠…` instead of `310…` in the VAT number or amounts |
| `timestamp_invalid` | error | Dates like `30/11/2026 14:05` |
| `timestamp_format` | warning | Valid ISO 8601 but not the `2022-03-13T14:40:40Z` form ZATCA's guideline shows |
| `amount_format` | error | `SAR 2,300.00` and other amounts that are not plain numbers |
| `vat_exceeds_total` | error | Tag 4 and tag 5 swapped |
| `vat_rate` | warning | VAT is not 15% of the VAT-inclusive total. Flags totals entered **before** VAT; mixed or zero-rated invoices can also trigger it |
| `too_long` | error | Payload over ZATCA's 700-character limit |
| `phase2_incomplete`, `hash_format` | error / warning | Some of the Phase 2 tags 6 to 8 present but not all; tag 6 not a Base64 SHA-256 digest |
| `signature_invalid`, `public_key_invalid`, `crypto_unavailable` | error | `--verify-signature`: tag 7 does not verify against tag 8 over tag 6, tag 8 is unreadable, or the optional crypto dependency is missing |
| `tag_order`, `unknown_tag`, `timestamp_future`, `negative_amount` | warning | Things that are probably wrong |

What it does **not** do (by default): verify Phase 2 signatures, validate the UBL XML, or talk to the FATOORA portal. Use ZATCA's Compliance and Enablement Toolbox (SDK) for full compliance checks.

With the optional crypto extra (`pip install 'zatca-qr-lint[crypto]'`), `zatca-qr check --verify-signature ...` can verify a Phase 2 ECDSA signature (tag 7, secp256k1) against the public key (tag 8) over the invoice hash (tag 6) and report `signature_invalid` on failure. This is an offline cryptographic check only; it does not confirm certificate issuance/chain of trust with ZATCA.

## In Python

```python
from zatca_qr_lint import check, encode, decode

report = check(qr_payload)
report.ok          # False if there is any error
report.fields      # {'seller_name': ..., 'vat_number': ..., ...}
for f in report.findings:
    print(f.severity, f.code, f.message)

# Build a correct Phase 1 payload (lengths counted in bytes, so Arabic is safe)
encode({
    "seller_name": "شركة بيليتيكا للحلول",
    "vat_number": "310122393500003",
    "timestamp": "2026-11-30T10:15:00Z",
    "invoice_total": "115.00",
    "vat_total": "15.00",
})
```

`encode` is tested against the worked example in ZATCA's guideline, byte for byte.

## Other commands

```bash
zatca-qr decode <payload>        # fields as JSON
zatca-qr encode --seller "Bilytica" --vat-number 310122393500003 \
  --timestamp 2026-11-30T10:15:00Z --total 115.00 --vat 15.00
cat payloads.txt | zatca-qr check --json   # one payload per line
zatca-qr check --verify-signature <payload>  # optional Phase 2 crypto check (needs crypto extra)
```

## Why this exists

I've spent 25 years on data platforms, and most data problems in the Gulf turn out to be the same few problems: Arabic text that went through a system that wasn't ready for it, numbers formatted for people instead of machines, and checks nobody ran because nobody owned them. E-invoicing QR codes have all three. The checks are simple; running them on every invoice is what matters.

Part of a small set of open tools for data work in Saudi Arabia and the GCC:

- [gulf-pii-scanner](https://github.com/usmanbilytica/gulf-pii-scanner): find Saudi and UAE personal data in your tables, with real check-digit validation
- [gulf-date-dim](https://github.com/usmanbilytica/gulf-date-dim): a Gulf date dimension with Hijri dates, weekend history and Saudi holidays
- [Gulf Text-to-SQL Bench](https://github.com/usmanbilytica/arabic-text-to-sql-bench): does your LLM understand the same question in English, MSA and Gulf dialect?
- [Awesome GCC Data & AI](https://github.com/usmanbilytica/awesome-gcc-data-ai): a practical guide to data and AI in the region

## Contributing

Bug reports with a real (redacted) payload that the tool gets wrong are the most useful thing you can send. If your ERP or POS produces a mistake that isn't on the list, open an issue and we'll add a check for it.

This project is not affiliated with ZATCA. Always confirm compliance against ZATCA's official documentation and tools.

## License

MIT
