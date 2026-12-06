"""SQS worker: verifies stored documents and records exactly one outcome.

Delivery is at-least-once (EventBridge -> SQS). Effects are made idempotent by
conditional state transitions: a duplicate or late message for a finalized
document is a no-op. Failures are reported per record (partial batch
response), so healthy records in the same batch are not retried.
"""

from __future__ import annotations

import json
import os
import time
from functools import cache
from typing import Any

import boto3

from . import document, obs, state


class TransientError(RuntimeError):
    """Infrastructure problem worth retrying (the message returns to the queue)."""


@cache
def _s3() -> Any:
    return boto3.client("s3")


@cache
def _store() -> state.StateStore:
    return state.StateStore(boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"]))


def _fault(document_id: str) -> None:
    """Game-day hook. Off unless FAULT_MODE=on; only hits IDs with the test prefix."""
    prefix = os.environ.get("FAULT_DOCUMENT_PREFIX", "")
    if os.environ.get("FAULT_MODE") == "on" and prefix and document_id.startswith(prefix):
        raise TransientError("injected fault (game day)")


def _object_ref(body: str) -> tuple[str, str]:
    msg = json.loads(body)
    detail = msg.get("detail") or {}
    return detail["bucket"]["name"], detail["object"]["key"]


def process(body: str) -> str:
    """Process one message. Returns the outcome; raises to request a retry."""
    bucket, key = _object_ref(body)
    if bucket != os.environ["BUCKET_NAME"]:
        obs.log("WARN", "message for an unexpected bucket ignored")
        return "ignored"
    parsed = state.parse_object_key(key)
    if parsed is None:
        obs.log("WARN", "object key outside the contract ignored")
        return "ignored"
    owner, document_id, key_digest = parsed
    store = _store()
    record_key = state.pk(owner, document_id)
    log = {"owner_id": owner, "document_id": document_id}

    claimed = store.claim(record_key, key_digest)
    if claimed is None:
        current = store.get(record_key)
        if current is None:
            obs.log("WARN", "object without state record", **log)
            obs.metric("Orphan")
            return "orphan"
        obs.log("INFO", "duplicate delivery, no effect", status=current["status"], **log)
        obs.metric("Duplicate")
        return "duplicate"

    version = int(claimed["version"])
    started = time.time()
    try:
        _fault(document_id)
        raw = _s3().get_object(Bucket=bucket, Key=key)["Body"].read()
    except Exception as exc:
        store.mark_retryable(record_key, version, type(exc).__name__)
        obs.log("WARN", "retryable failure", error_type=type(exc).__name__, **log)
        obs.metric("RetryableFailure")
        raise TransientError(type(exc).__name__) from exc

    outcome, reason = state.VERIFIED, None
    try:
        doc = document.parse(raw)
        if doc.digest != claimed["digest"]:
            outcome, reason = state.REJECTED, "integrity_mismatch"
        elif doc.document_id != document_id:
            outcome, reason = state.REJECTED, "document_id_mismatch"
    except document.ValidationError as exc:
        # A stored object that no longer validates was modified after
        # acceptance: a business rejection, never a retry loop.
        outcome, reason = state.REJECTED, f"integrity_mismatch:{exc.code}"

    if not store.finalize(record_key, version, outcome, reason):
        obs.log("INFO", "lost finalize race, another delivery won", **log)
        obs.metric("Duplicate")
        return "duplicate"
    latency_ms = (time.time() - started) * 1000
    obs.log("INFO", "finalized", status=outcome, reason=reason, **log)
    obs.metric("Verified" if outcome == state.VERIFIED else "Rejected", stage="worker")
    obs.metric("ProcessingLatency", latency_ms, unit="Milliseconds")
    return outcome


def handler(event: dict[str, Any], context: Any = None) -> dict[str, Any]:
    failures = []
    for record in event.get("Records", []):
        try:
            process(record["body"])
        except (KeyError, ValueError) as exc:
            # Malformed message: retrying cannot fix it, but dropping it would
            # lose evidence. Report it so it ends in the DLQ after maxReceiveCount.
            obs.log("ERROR", "malformed message", error_type=type(exc).__name__)
            obs.metric("Malformed")
            failures.append({"itemIdentifier": record["messageId"]})
        except Exception as exc:
            obs.log("WARN", "record will be retried", error_type=type(exc).__name__)
            failures.append({"itemIdentifier": record["messageId"]})
    return {"batchItemFailures": failures}
