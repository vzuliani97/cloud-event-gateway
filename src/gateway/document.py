"""Document contract: schema validation, money rules and the canonical digest.

The canonical form is the UTF-8 JSON encoding of the document *without* the
``checksum_sha256`` field, with sorted keys, no insignificant whitespace and
non-ASCII characters kept as-is. The SHA-256 of those bytes is the document
digest. It is an integrity check, not authentication: the caller is
authenticated separately by IAM (SigV4) at the API.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

SCHEMA_VERSION = 1
MAX_BODY_BYTES = 64 * 1024
MAX_LINES = 200
# ISO 4217 currencies accepted by the MVP. Amounts are integers in minor units.
CURRENCIES = {"COP", "USD", "EUR", "AUD"}
MAX_AMOUNT_MINOR = 10**15  # keeps every total well inside a DynamoDB number

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_TOP_FIELDS = {
    "schema_version",
    "document_id",
    "event_id",
    "invoice_number",
    "currency",
    "issued_at",
    "lines",
    "total_minor",
    "checksum_sha256",
}
_LINE_FIELDS = {"description", "quantity", "unit_price_minor", "line_total_minor"}


class ValidationError(ValueError):
    """The document breaks the contract. ``code`` is safe to return to callers."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class Document:
    document_id: str
    event_id: str
    digest: str
    body: dict[str, Any]


def canonical_bytes(doc: dict[str, Any]) -> bytes:
    content = {k: v for k, v in doc.items() if k != "checksum_sha256"}
    return json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def digest(doc: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes(doc)).hexdigest()


def _int(value: Any, field: str, *, minimum: int = 0) -> int:
    # bool is a subclass of int; reject it explicitly. Floats are never money.
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError("invalid_field", f"{field} must be an integer")
    if value < minimum or value > MAX_AMOUNT_MINOR:
        raise ValidationError("invalid_field", f"{field} out of range")
    return value


def _str(value: Any, field: str, max_len: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_len:
        raise ValidationError("invalid_field", f"{field} must be a non-empty string <= {max_len}")
    return value


def validate(doc: Any) -> Document:
    """Validate structure, business arithmetic and the declared checksum."""
    if not isinstance(doc, dict):
        raise ValidationError("invalid_document", "document must be a JSON object")
    missing = _TOP_FIELDS - doc.keys()
    if missing:
        raise ValidationError("missing_field", ", ".join(sorted(missing)))
    unknown = doc.keys() - _TOP_FIELDS
    if unknown:
        raise ValidationError("unknown_field", ", ".join(sorted(unknown)))
    if doc["schema_version"] != SCHEMA_VERSION:
        raise ValidationError("unsupported_schema", "schema_version must be 1")

    document_id = doc["document_id"]
    if not isinstance(document_id, str) or not _ID.match(document_id):
        raise ValidationError("invalid_field", "document_id must match [A-Za-z0-9._-]{1,64}")
    event_id = doc["event_id"]
    if not isinstance(event_id, str) or not _ID.match(event_id):
        raise ValidationError("invalid_field", "event_id must match [A-Za-z0-9._-]{1,64}")
    _str(doc["invoice_number"], "invoice_number", 40)
    if doc["currency"] not in CURRENCIES:
        raise ValidationError("invalid_field", "currency not supported")
    if not isinstance(doc["issued_at"], str) or not _DATE.match(doc["issued_at"]):
        raise ValidationError("invalid_field", "issued_at must be YYYY-MM-DD")

    lines = doc["lines"]
    if not isinstance(lines, list) or not 1 <= len(lines) <= MAX_LINES:
        raise ValidationError("invalid_field", f"lines must contain 1..{MAX_LINES} items")
    computed_total = 0
    for i, line in enumerate(lines):
        if not isinstance(line, dict) or line.keys() != _LINE_FIELDS:
            raise ValidationError("invalid_line", f"line {i} must have exactly {sorted(_LINE_FIELDS)}")
        _str(line["description"], f"lines[{i}].description", 120)
        qty = _int(line["quantity"], f"lines[{i}].quantity", minimum=1)
        unit = _int(line["unit_price_minor"], f"lines[{i}].unit_price_minor")
        total = _int(line["line_total_minor"], f"lines[{i}].line_total_minor")
        if qty * unit != total:
            raise ValidationError("arithmetic_mismatch", f"line {i}: quantity * unit_price != line_total")
        computed_total += total
    if _int(doc["total_minor"], "total_minor") != computed_total:
        raise ValidationError("arithmetic_mismatch", "total_minor != sum of line totals")

    declared = doc["checksum_sha256"]
    if not isinstance(declared, str) or not _HEX64.match(declared):
        raise ValidationError("invalid_field", "checksum_sha256 must be 64 lowercase hex chars")
    actual = digest(doc)
    if declared != actual:
        raise ValidationError("checksum_mismatch", "checksum_sha256 does not match the canonical content")
    return Document(document_id=document_id, event_id=event_id, digest=actual, body=doc)


def parse(raw: bytes) -> Document:
    if len(raw) > MAX_BODY_BYTES:
        raise ValidationError("payload_too_large", f"body exceeds {MAX_BODY_BYTES} bytes")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError("malformed_json", "body is not valid UTF-8 JSON") from exc
    except RecursionError as exc:
        # Found by fuzzing: 64 KiB of nested brackets exhausts the parser's recursion
        # limit. Without this the API answered 500 and paged on a client error.
        raise ValidationError("malformed_json", "JSON nesting is too deep") from exc
    return validate(doc)
