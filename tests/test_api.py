import json

import boto3

from conftest import (
    OPERATOR,
    OUTSIDER,
    PRODUCER,
    PRODUCER_B,
    http,
    s3_message,
    session_arn,
    sqs_event,
    submit,
)
from gateway import api, document, state, worker


def test_submit_accepts_and_stores_encrypted_object(aws, make_doc):
    doc = make_doc()
    resp = submit(doc)
    assert resp["statusCode"] == 202
    assert resp["json"]["status"] == state.QUEUED
    owner = state.owner_id(PRODUCER)
    key = state.object_key(owner, "inv-1", doc["checksum_sha256"])
    head = boto3.client("s3").head_object(Bucket="ceg-docs", Key=key)
    assert head["ServerSideEncryption"] == "aws:kms"


def test_base64_body_is_supported(aws, make_doc):
    event = http("POST /documents", session_arn(PRODUCER), make_doc(), b64=True)
    assert api.handler(event)["statusCode"] == 202


def test_unauthenticated_call_is_denied(aws, make_doc):
    assert api.handler(http("POST /documents", None, make_doc()))["statusCode"] == 403


def test_principal_outside_allowlist_is_denied(aws, make_doc):
    assert submit(make_doc(), session_arn(OUTSIDER))["statusCode"] == 403
    assert submit(make_doc(), session_arn(OPERATOR))["statusCode"] == 403


def test_unknown_route(aws):
    assert api.handler(http("DELETE /documents", session_arn(PRODUCER)))["statusCode"] == 404


def test_duplicate_same_content_is_stable(aws, make_doc):
    doc = make_doc()
    first = submit(doc)
    again = submit(doc, session_arn(PRODUCER, "another-session"))
    assert again["statusCode"] == 200
    assert again["json"]["duplicate"] is True
    assert again["json"]["digest"] == first["json"]["digest"]


def test_same_id_different_content_conflicts(aws, make_doc):
    doc = make_doc()
    submit(doc)
    changed = {**doc, "invoice_number": "SYN-CHANGED"}
    changed["checksum_sha256"] = document.digest(changed)
    resp = submit(changed)
    assert resp["statusCode"] == 409
    assert resp["json"]["error"] == "conflict"


def test_same_id_for_two_owners_does_not_collide(aws, make_doc):
    doc = make_doc()
    assert submit(doc)["statusCode"] == 202
    assert submit(doc, session_arn(PRODUCER_B))["statusCode"] == 202


def test_bad_payloads(aws, make_doc):
    assert submit("{nope")["statusCode"] == 400
    assert submit({"schema_version": 1})["json"]["error"] == "missing_field"
    big = api.handler(http("POST /documents", session_arn(PRODUCER), "x" * (70 * 1024)))
    assert big["statusCode"] == 413


def test_status_is_owner_scoped(aws, make_doc):
    submit(make_doc())
    path = {"document_id": "inv-1"}
    own = api.handler(http("GET /documents/{document_id}", session_arn(PRODUCER), path=path))
    other = api.handler(http("GET /documents/{document_id}", session_arn(PRODUCER_B), path=path))
    assert own["statusCode"] == 200
    assert other["statusCode"] == 404  # indistinguishable from missing


def test_retry_repairs_crash_between_state_and_object(aws, make_doc):
    """Simulate a crash after the state write but before the S3 write."""
    doc = make_doc()
    owner = state.owner_id(PRODUCER)
    key = state.object_key(owner, "inv-1", doc["checksum_sha256"])
    api._store().create_pending(
        owner=owner, document_id="inv-1", event_id=doc["event_id"], digest=doc["checksum_sha256"], key=key
    )
    resp = submit(doc)
    assert resp["statusCode"] == 202
    assert resp["json"]["status"] == state.QUEUED
    boto3.client("s3").head_object(Bucket="ceg-docs", Key=key)


def _replay(principal, owner, doc_id="inv-1"):
    path = {"owner_id": owner, "document_id": doc_id}
    route = "POST /ops/documents/{owner_id}/{document_id}/replay"
    return api.handler(http(route, principal, path=path))


def test_replay_requires_operator(aws, make_doc):
    submit(make_doc())
    owner = state.owner_id(PRODUCER)
    assert _replay(session_arn(PRODUCER), owner)["statusCode"] == 403


def test_replay_of_final_document_is_refused(aws, make_doc):
    doc = make_doc()
    submit(doc)
    owner = state.owner_id(PRODUCER)
    worker.handler(sqs_event(s3_message(state.object_key(owner, "inv-1", doc["checksum_sha256"]))))
    resp = _replay(session_arn(OPERATOR), owner)
    assert resp["statusCode"] == 409


def test_replay_enqueues_and_audits(aws, make_doc):
    submit(make_doc())
    owner = state.owner_id(PRODUCER)
    resp = _replay(session_arn(OPERATOR), owner)
    assert resp["statusCode"] == 202
    msgs = boto3.client("sqs").receive_message(QueueUrl=aws["queue_url"]).get("Messages", [])
    assert len(msgs) == 1
    assert json.loads(msgs[0]["Body"])["source"] == "cloud-event-gateway.replay"
    item = api._store().get(state.pk(owner, "inv-1"))
    assert int(item["replay_count"]) == 1
    assert "arn:" not in item["last_replay_by"]  # opaque operator id, no ARN stored


def test_internal_errors_are_not_leaked(aws, make_doc, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("secret detail")

    monkeypatch.setattr(api.state.StateStore, "create_pending", boom)
    resp = submit(make_doc())
    assert resp["statusCode"] == 500
    assert "secret" not in resp["body"]


def test_deeply_nested_body_returns_400(aws):
    resp = api.handler(http("POST /documents", session_arn(PRODUCER), "[" * 30000 + "]" * 30000))
    assert resp["statusCode"] == 400
