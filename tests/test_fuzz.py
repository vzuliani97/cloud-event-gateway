"""Property-based fuzzing of the document contract (Hypothesis).

The parser faces untrusted bytes. Whatever arrives, it must either return a
valid Document or raise ValidationError: never another exception, and never
accept content whose arithmetic or checksum is wrong.
"""

import json
import string

from hypothesis import given, settings
from hypothesis import strategies as st

from gateway import document

ids = st.text(alphabet=string.ascii_letters + string.digits + "._-", min_size=1, max_size=64).filter(
    lambda s: s[0].isalnum()
)
lines = st.lists(
    st.builds(
        lambda d, q, u: {"description": d, "quantity": q, "unit_price_minor": u, "line_total_minor": q * u},
        st.text(min_size=1, max_size=40).filter(str.strip),
        st.integers(min_value=1, max_value=1000),
        st.integers(min_value=0, max_value=10**9),
    ),
    min_size=1,
    max_size=10,
)


@st.composite
def valid_documents(draw):
    body = {
        "schema_version": 1,
        "document_id": draw(ids),
        "event_id": draw(ids),
        "invoice_number": draw(st.text(min_size=1, max_size=40).filter(str.strip)),
        "currency": draw(st.sampled_from(sorted(document.CURRENCIES))),
        "issued_at": "2026-12-06",
        "lines": draw(lines),
    }
    body["total_minor"] = sum(line["line_total_minor"] for line in body["lines"])
    body["checksum_sha256"] = document.digest(body)
    return body


@settings(max_examples=300, deadline=None)
@given(st.binary(max_size=2048))
def test_arbitrary_bytes_never_crash_the_parser(raw):
    try:
        document.parse(raw)
    except document.ValidationError:
        pass


@settings(max_examples=300, deadline=None)
@given(
    st.recursive(
        st.none() | st.booleans() | st.integers() | st.floats() | st.text(),
        lambda c: st.lists(c) | st.dictionaries(st.text(), c),
        max_leaves=20,
    )
)
def test_arbitrary_json_values_never_crash_the_validator(value):
    try:
        document.validate(value)
    except document.ValidationError:
        pass


@settings(max_examples=200, deadline=None)
@given(valid_documents())
def test_valid_documents_round_trip_with_a_stable_digest(doc):
    parsed = document.parse(json.dumps(doc, indent=2).encode())
    assert parsed.digest == doc["checksum_sha256"]


@settings(max_examples=200, deadline=None)
@given(valid_documents(), st.integers(min_value=1, max_value=10**6))
def test_any_total_change_is_rejected(doc, delta):
    doc = {**doc, "total_minor": doc["total_minor"] + delta}
    doc["checksum_sha256"] = document.digest(doc)
    try:
        document.validate(doc)
    except document.ValidationError as exc:
        assert exc.code in {"arithmetic_mismatch", "invalid_field"}
    else:
        raise AssertionError("a wrong total was accepted")


def test_deeply_nested_json_is_a_client_error_not_a_crash():
    # Regression: found while fuzzing; it used to raise RecursionError (HTTP 500).
    raw = b"[" * 30000 + b"]" * 30000
    try:
        document.parse(raw)
    except document.ValidationError as exc:
        assert exc.code == "malformed_json"
    else:
        raise AssertionError("nested input was accepted")


@settings(max_examples=50, deadline=None)
@given(st.integers(min_value=1000, max_value=32000), st.sampled_from([b"[", b'{"a":']))
def test_any_nesting_depth_is_handled(depth, opener):
    closer = b"]" if opener == b"[" else b"}"
    try:
        document.parse(opener * depth + closer * depth)
    except document.ValidationError:
        pass
