import json
import random

import boto3

from conftest import PRODUCER, s3_message, sqs_event, submit
from gateway import state, worker

OWNER = state.owner_id(PRODUCER)


def key_for(doc):
    return state.object_key(OWNER, doc["document_id"], doc["checksum_sha256"])


def item(doc_id):
    return worker._store().get(state.pk(OWNER, doc_id))


def test_verifies_accepted_document(aws, make_doc):
    doc = make_doc()
    submit(doc)
    assert worker.handler(sqs_event(s3_message(key_for(doc)))) == {"batchItemFailures": []}
    assert item("inv-1")["status"] == state.VERIFIED


def test_duplicate_delivery_has_no_second_effect(aws, make_doc):
    doc = make_doc()
    submit(doc)
    worker.handler(sqs_event(s3_message(key_for(doc))))
    version = item("inv-1")["version"]
    worker.handler(sqs_event(s3_message(key_for(doc)), s3_message(key_for(doc))))
    after = item("inv-1")
    assert after["status"] == state.VERIFIED
    assert after["version"] == version
    assert "finalized_at" in after


def test_worker_can_win_race_with_ingest(aws, make_doc):
    """S3 event arrives while the record is still PENDING_UPLOAD."""
    doc = make_doc()
    key = key_for(doc)
    worker._store().create_pending(
        owner=OWNER, document_id="inv-1", event_id="e", digest=doc["checksum_sha256"], key=key
    )
    boto3.client("s3").put_object(Bucket="ceg-docs", Key=key, Body=json.dumps(doc).encode())
    worker.handler(sqs_event(s3_message(key)))
    assert item("inv-1")["status"] == state.VERIFIED
    assert worker._store().mark_queued(state.pk(OWNER, "inv-1")) is False  # no regression


def test_tampered_object_is_rejected_not_retried(aws, make_doc):
    doc = make_doc()
    submit(doc)
    tampered = {**doc, "total_minor": doc["total_minor"] + 100}
    boto3.client("s3").put_object(Bucket="ceg-docs", Key=key_for(doc), Body=json.dumps(tampered).encode())
    assert worker.handler(sqs_event(s3_message(key_for(doc)))) == {"batchItemFailures": []}
    rec = item("inv-1")
    assert rec["status"] == state.REJECTED
    assert rec["reason"].startswith("integrity_mismatch")


def test_tampered_object_with_recomputed_checksum_is_rejected(aws, make_doc):
    """Attacker rewrites content and checksum: the trusted digest in state catches it."""
    from gateway import document

    doc = make_doc()
    submit(doc)
    forged = {**doc, "invoice_number": "SYN-FORGED"}
    forged["checksum_sha256"] = document.digest(forged)
    boto3.client("s3").put_object(Bucket="ceg-docs", Key=key_for(doc), Body=json.dumps(forged).encode())
    worker.handler(sqs_event(s3_message(key_for(doc))))
    assert item("inv-1")["reason"] == "integrity_mismatch"


def test_partial_batch_failure_isolates_the_bad_record(aws, make_doc, monkeypatch):
    monkeypatch.setenv("FAULT_MODE", "on")
    monkeypatch.setenv("FAULT_DOCUMENT_PREFIX", "chaos-")
    docs = [make_doc("ok-1"), make_doc("chaos-1"), make_doc("ok-2")]
    for d in docs:
        submit(d)
    result = worker.handler(sqs_event(*(s3_message(key_for(d)) for d in docs)))
    assert result == {"batchItemFailures": [{"itemIdentifier": "m1"}]}
    assert item("ok-1")["status"] == state.VERIFIED
    assert item("ok-2")["status"] == state.VERIFIED
    assert item("chaos-1")["status"] == state.RETRYABLE_FAILURE
    # Fault cleared: the redelivered message completes.
    monkeypatch.setenv("FAULT_MODE", "off")
    assert worker.handler(sqs_event(s3_message(key_for(docs[1])))) == {"batchItemFailures": []}
    assert item("chaos-1")["status"] == state.VERIFIED
    assert int(item("chaos-1")["attempts"]) == 2


def test_fault_hook_is_inert_by_default(aws, make_doc):
    doc = make_doc("chaos-2")
    submit(doc)
    worker.handler(sqs_event(s3_message(key_for(doc))))
    assert item("chaos-2")["status"] == state.VERIFIED


def test_malformed_and_foreign_messages(aws):
    result = worker.handler(
        sqs_event("not json", s3_message("incoming/x.json"), s3_message("k", bucket="other"))
    )
    # Malformed is kept for the DLQ; foreign keys and buckets are ignored.
    assert result == {"batchItemFailures": [{"itemIdentifier": "m0"}]}


def test_100_unique_with_100_duplicate_deliveries(aws, make_doc):
    """Local reconciliation of at-least-once delivery (acceptance A-03, local run)."""
    rng = random.Random(3)
    docs = [make_doc(f"bulk-{i:03d}") for i in range(100)]
    for d in docs:
        assert submit(d)["statusCode"] == 202
    # Producer retries: 100 duplicate submissions must not create new work.
    for d in docs:
        assert submit(d)["statusCode"] == 200
    deliveries = [s3_message(key_for(d)) for d in docs] * 2
    rng.shuffle(deliveries)
    outcomes = {}
    for i in range(0, len(deliveries), 10):
        batch = deliveries[i : i + 10]
        assert worker.handler(sqs_event(*batch))["batchItemFailures"] == []
    for d in docs:
        rec = item(d["document_id"])
        outcomes[rec["status"]] = outcomes.get(rec["status"], 0) + 1
        assert int(rec["attempts"]) == 1  # exactly one claim reached the worker logic
    assert outcomes == {state.VERIFIED: 100}
