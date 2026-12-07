"""Check ZATCA (Saudi e-invoicing / Fatoora) QR codes for the mistakes that get invoices rejected."""

__version__ = "0.1.0"

from .checks import Finding, Report, check  # noqa: E402
from .tlv import DecodeError, Record, decode, encode  # noqa: E402

__all__ = ["check", "Report", "Finding", "encode", "decode", "Record", "DecodeError", "__version__"]
