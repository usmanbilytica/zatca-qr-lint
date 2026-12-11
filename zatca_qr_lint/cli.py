"""Command line: zatca-qr check | scan | decode | encode."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path

from . import __version__
from .checks import ERROR, INFO, WARNING, check
from .tlv import encode

ICON = {ERROR: "✗", WARNING: "!", INFO: "i"}
QR_COLUMN_HINTS = ("qr", "qr_code", "qrcode", "zatca_qr", "qr_base64", "رمز_الاستجابة")


def _print_report(rep, show_info: bool) -> None:
    for k, v in rep.fields.items():
        shown = v if len(str(v)) <= 70 else str(v)[:67] + "..."
        print(f"  {k:<22} {shown}")
    findings = [f for f in rep.findings if show_info or f.severity != INFO]
    if findings:
        print()
    for f in findings:
        tag = f" [tag {f.tag}]" if f.tag else ""
        print(f"  {ICON[f.severity]} {f.severity}{tag} {f.code}: {f.message}")
    status = "PASS" if rep.ok else "FAIL"
    print(f"\n  {status}: {len(rep.errors)} error(s), {len(rep.warnings)} warning(s)")


def _failed(rep, fail_on: str) -> bool:
    return bool(rep.errors) or (fail_on == "warning" and bool(rep.warnings))


def cmd_check(args) -> int:
    payloads = args.payload or [line for line in sys.stdin.read().split() if line]
    reports = [check(p, verify_signature=args.verify_signature) for p in payloads]
    if args.json:
        print(json.dumps([r.as_dict() for r in reports], ensure_ascii=False, indent=2))
    else:
        for i, rep in enumerate(reports):
            if len(reports) > 1:
                print(f"QR {i + 1}")
            _print_report(rep, args.info)
            if i < len(reports) - 1:
                print()
    return 1 if any(_failed(r, args.fail_on) for r in reports) else 0


def _find_column(header: list[str], wanted: str | None) -> str:
    if wanted:
        if wanted not in header:
            raise SystemExit(f"Column {wanted!r} not found. Columns: {', '.join(header)}")
        return wanted
    lowered = {h.strip().lower(): h for h in header}
    for hint in QR_COLUMN_HINTS:
        if hint in lowered:
            return lowered[hint]
    raise SystemExit("Could not tell which column holds the QR payload; pass --column.")


def cmd_scan(args) -> int:
    path = Path(args.file)
    delimiter = "\t" if path.suffix.lower() in {".tsv", ".tab"} else ","
    with path.open(newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh, delimiter=delimiter)
        column = _find_column(reader.fieldnames or [], args.column)
        id_col = args.id_column
        rows = []
        for n, row in enumerate(reader, start=2):
            rows.append((row.get(id_col) if id_col else f"row {n}",
                         check(row.get(column) or "", verify_signature=args.verify_signature)))

    failed = [(i, r) for i, r in rows if _failed(r, args.fail_on)]
    if args.json:
        print(json.dumps(
            {"file": str(path), "column": column, "invoices": len(rows), "failed": len(failed),
             "results": [{"id": i, **r.as_dict()} for i, r in rows]},
            ensure_ascii=False, indent=2))
        return 1 if failed else 0

    codes = Counter((f.severity, f.code) for _, r in rows for f in r.findings if f.severity != INFO)
    print(f"{path.name}: {len(rows)} invoice QR codes checked in column {column!r}")
    print(f"{len(rows) - len(failed)} passed, {len(failed)} failed\n")
    if codes:
        print("| Issue | Severity | Invoices |")
        print("|---|---|---|")
        for (sev, code), count in codes.most_common():
            print(f"| {code} | {sev} | {count} |")
        print()
    for ident, rep in failed[: args.limit]:
        first = next((f for f in rep.findings if f.severity == ERROR), rep.findings[0])
        print(f"- {ident}: {first.code}: {first.message}")
    if len(failed) > args.limit:
        print(f"... and {len(failed) - args.limit} more (use --json for all)")
    return 1 if failed else 0


def cmd_decode(args) -> int:
    rep = check(args.payload)
    print(json.dumps(rep.fields, ensure_ascii=False, indent=2))
    return 0 if rep.fields else 1


def cmd_encode(args) -> int:
    fields = {
        "seller_name": args.seller,
        "vat_number": args.vat_number,
        "timestamp": args.timestamp,
        "invoice_total": args.total,
        "vat_total": args.vat,
    }
    print(encode(fields))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="zatca-qr", description="Check ZATCA e-invoice QR codes.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check", help="check one or more Base64 QR payloads (or read them from stdin)")
    c.add_argument("payload", nargs="*")
    c.add_argument("--json", action="store_true")
    c.add_argument("--info", action="store_true", help="also show informational notes")
    c.add_argument("--fail-on", choices=["error", "warning"], default="error")
    c.add_argument("--verify-signature", action="store_true",
                   help="verify Phase 2 tag 7 signature against tag 8 public key (needs crypto extra)")
    c.set_defaults(func=cmd_check)

    s = sub.add_parser("scan", help="check every QR payload in a CSV or TSV export")
    s.add_argument("file")
    s.add_argument("--column", help="column holding the Base64 payload (guessed if omitted)")
    s.add_argument("--id-column", help="column to identify invoices in the report, e.g. invoice_no")
    s.add_argument("--json", action="store_true")
    s.add_argument("--limit", type=int, default=20, help="failed invoices to list (default 20)")
    s.add_argument("--fail-on", choices=["error", "warning"], default="error")
    s.add_argument("--verify-signature", action="store_true",
                   help="verify Phase 2 tag 7 signature against tag 8 public key (needs crypto extra)")
    s.set_defaults(func=cmd_scan)

    d = sub.add_parser("decode", help="print the fields inside a payload as JSON")
    d.add_argument("payload")
    d.set_defaults(func=cmd_decode)

    e = sub.add_parser("encode", help="build a Phase 1 payload (tags 1-5)")
    e.add_argument("--seller", required=True)
    e.add_argument("--vat-number", required=True)
    e.add_argument("--timestamp", required=True, help="e.g. 2022-03-13T14:40:40Z")
    e.add_argument("--total", required=True, help="invoice total including VAT")
    e.add_argument("--vat", required=True, help="VAT total")
    e.set_defaults(func=cmd_encode)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
