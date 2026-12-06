import json

import pytest

from gateway import document


def test_valid_document_round_trip(make_doc):
    doc = make_doc()
    parsed = document.parse(json.dumps(doc).encode())
    assert parsed.digest == doc["checksum_sha256"]
    assert parsed.document_id == "inv-1"


def test_digest_ignores_key_order_and_whitespace(make_doc):
    doc = make_doc()
    shuffled = json.dumps(dict(reversed(list(doc.items()))), indent=2).encode()
    assert document.parse(shuffled).digest == doc["checksum_sha256"]


def test_digest_keeps_unicode(make_doc):
    doc = make_doc()
    doc["lines"][0]["description"] = "Anillo ñandú €"
    assert "ñandú".encode() in document.canonical_bytes(doc)


def _with(doc, **changes):
    doc = {**doc, **changes}
    doc["checksum_sha256"] = document.digest(doc)
    return doc


@pytest.mark.parametrize(
    ("mutate", "code"),
    [
        (lambda d: {**d, "invoice_number": "SYN-TAMPERED"}, "checksum_mismatch"),
        (lambda d: _with(d, total_minor=d["total_minor"] + 1), "arithmetic_mismatch"),
        (lambda d: _with(d, total_minor=float(d["total_minor"])), "invalid_field"),
        (lambda d: _with(d, total_minor=True), "invalid_field"),
        (lambda d: _with(d, currency="BTC"), "invalid_field"),
        (lambda d: _with(d, document_id="../etc/passwd"), "invalid_field"),
        (lambda d: _with(d, schema_version=2), "unsupported_schema"),
        (lambda d: _with(d, extra="x"), "unknown_field"),
        (lambda d: {k: v for k, v in d.items() if k != "event_id"}, "missing_field"),
        (lambda d: _with(d, lines=[]), "invalid_field"),
        (lambda d: {**d, "checksum_sha256": "ABC"}, "invalid_field"),
    ],
)
def test_contract_violations(make_doc, mutate, code):
    with pytest.raises(document.ValidationError) as err:
        document.validate(mutate(make_doc()))
    assert err.value.code == code


def test_negative_quantity_rejected(make_doc):
    doc = make_doc()
    doc["lines"][0]["quantity"] = -1
    doc["checksum_sha256"] = document.digest(doc)
    with pytest.raises(document.ValidationError) as err:
        document.validate(doc)
    assert err.value.code == "invalid_field"


def test_malformed_json():
    with pytest.raises(document.ValidationError) as err:
        document.parse(b"{not json")
    assert err.value.code == "malformed_json"


def test_oversized_body():
    with pytest.raises(document.ValidationError) as err:
        document.parse(b" " * (document.MAX_BODY_BYTES + 1))
    assert err.value.code == "payload_too_large"
