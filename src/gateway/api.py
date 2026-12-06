"""HTTP API handler (API Gateway HTTP API, payload v2, IAM authorization).

Routes:
  POST /documents                                       producer: submit
  GET  /documents/{document_id}                         producer: own status
  POST /ops/documents/{owner_id}/{document_id}/replay   operator: re-enqueue

API Gateway enforces SigV4 and route-level IAM. The handler checks the caller
again (defense in depth) and derives the owner only from the authenticated
principal, never from the payload.
"""

from __future__ import annotations

import base64
import json
import os
from functools import cache
from typing import Any

import boto3
from botocore.exceptions import ClientError

from . import document, obs, state


@cache
def _s3() -> Any:
    return boto3.client("s3")


@cache
def _sqs() -> Any:
    return boto3.client("sqs")


@cache
def _store() -> state.StateStore:
    return state.StateStore(boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"]))


def _allowed(var: str) -> set[str]:
    return {a.strip() for a in os.environ.get(var, "").split(",") if a.strip()}


def _resp(status: int, body: dict[str, Any]) -> dict[str, Any]:
    return {
        "statusCode": status,
        "headers": {"content-type": "application/json", "cache-control": "no-store"},
        "body": json.dumps(body),
    }


def _error(status: int, code: str, detail: str = "") -> dict[str, Any]:
    return _resp(status, {"error": code, "detail": detail})


def _caller(event: dict[str, Any]) -> str | None:
    iam = event.get("requestContext", {}).get("authorizer", {}).get("iam") or {}
    return iam.get("userArn")


def _view(item: dict[str, Any]) -> dict[str, Any]:
    out = {
        "document_id": item["document_id"],
        "status": item["status"],
        "digest": item["digest"],
        "version": int(item["version"]),
    }
    for field in ("reason", "created_at_ms", "finalized_at_ms"):
        if item.get(field) is not None:
            out[field] = item[field] if field == "reason" else int(item[field])
    return out


def _put_object(bucket: str, key: str, body: bytes, kms_key: str) -> None:
    """Conditional create. An existing object under the same content-addressed key is fine."""
    try:
        _s3().put_object(
            Bucket=bucket,
            Key=key,
            Body=body,
            ContentType="application/json",
            ServerSideEncryption="aws:kms",
            SSEKMSKeyId=kms_key,
            IfNoneMatch="*",
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") not in (
            "PreconditionFailed",
            "ConditionalRequestConflict",
        ):
            raise


def submit(event: dict[str, Any], principal: str) -> dict[str, Any]:
    if state.normalize_principal(principal) not in _allowed("PRODUCER_PRINCIPALS"):
        return _error(403, "forbidden")
    raw = event.get("body") or ""
    body = base64.b64decode(raw) if event.get("isBase64Encoded") else raw.encode("utf-8")
    try:
        doc = document.parse(body)
    except document.ValidationError as exc:
        obs.metric("Rejected", stage="ingest", code=exc.code)
        status = 413 if exc.code == "payload_too_large" else 400
        return _error(status, exc.code, exc.detail)

    owner = state.owner_id(principal)
    key = state.object_key(owner, doc.document_id, doc.digest)
    store = _store()
    created, item = store.create_pending(
        owner=owner, document_id=doc.document_id, event_id=doc.event_id, digest=doc.digest, key=key
    )
    log = {"owner_id": owner, "document_id": doc.document_id, "event_id": doc.event_id}
    if not created:
        if item["digest"] != doc.digest:
            obs.log("WARN", "conflicting content for an existing document", **log)
            obs.metric("Conflict")
            return _error(409, "conflict", "document_id already used with different content")
        if item["status"] != state.PENDING_UPLOAD:
            obs.log("INFO", "duplicate submission", status=item["status"], **log)
            obs.metric("Duplicate")
            return _resp(200, {**_view(item), "duplicate": True})
        obs.log("INFO", "repairing pending upload", **log)

    # Durable object first, then acknowledge. The worker re-parses the stored
    # bytes and recomputes the canonical digest against the one in state.
    _put_object(os.environ["BUCKET_NAME"], key, body, os.environ["KMS_KEY_ARN"])
    store.mark_queued(item["pk"])
    obs.log("INFO", "accepted", **log)
    obs.metric("Received")
    current = store.get(item["pk"]) or item
    return _resp(202, _view(current))


def status(event: dict[str, Any], principal: str) -> dict[str, Any]:
    if state.normalize_principal(principal) not in _allowed("PRODUCER_PRINCIPALS"):
        return _error(403, "forbidden")
    document_id = (event.get("pathParameters") or {}).get("document_id", "")
    item = _store().get(state.pk(state.owner_id(principal), document_id))
    # Another owner's document and a missing one look the same: no enumeration.
    if item is None:
        return _error(404, "not_found")
    return _resp(200, _view(item))


def replay(event: dict[str, Any], principal: str) -> dict[str, Any]:
    if state.normalize_principal(principal) not in _allowed("OPERATOR_PRINCIPALS"):
        return _error(403, "forbidden")
    params = event.get("pathParameters") or {}
    key = state.pk(params.get("owner_id", ""), params.get("document_id", ""))
    store = _store()
    item = store.get(key)
    if item is None:
        return _error(404, "not_found")
    if item["status"] in state.TERMINAL:
        return _error(409, "already_final", item["status"])
    bucket = os.environ["BUCKET_NAME"]
    try:
        _s3().head_object(Bucket=bucket, Key=item["object_key"])
    except ClientError:
        return _error(409, "object_missing", "producer must retry the submission")
    audited = store.record_replay(key, state.owner_id(principal))
    if audited is None:
        return _error(409, "already_final")
    message = {
        "source": "cloud-event-gateway.replay",
        "detail-type": "Object Created",
        "detail": {"bucket": {"name": bucket}, "object": {"key": item["object_key"]}},
    }
    _sqs().send_message(QueueUrl=os.environ["QUEUE_URL"], MessageBody=json.dumps(message))
    obs.log(
        "INFO",
        "operator replay",
        owner_id=item["owner_id"],
        document_id=item["document_id"],
        operator_id=state.owner_id(principal),
        replay_count=int(audited["replay_count"]),
    )
    obs.metric("Replayed")
    return _resp(202, _view(audited))


ROUTES = {
    "POST /documents": submit,
    "GET /documents/{document_id}": status,
    "POST /ops/documents/{owner_id}/{document_id}/replay": replay,
}


def handler(event: dict[str, Any], context: Any = None) -> dict[str, Any]:
    principal = _caller(event)
    if not principal:
        return _error(403, "forbidden")
    route = ROUTES.get(event.get("routeKey", ""))
    if route is None:
        return _error(404, "not_found")
    try:
        return route(event, principal)
    except Exception as exc:  # never leak internals to the caller
        obs.log("ERROR", "unhandled error", error_type=type(exc).__name__, route=event.get("routeKey"))
        obs.metric("ServerError")
        return _error(500, "internal_error")
