"""Document state in DynamoDB with versioned, conditional transitions.

State machine::

    PENDING_UPLOAD -> QUEUED -> PROCESSING -> VERIFIED | REJECTED
                                          \\-> RETRYABLE_FAILURE -> PROCESSING

VERIFIED and REJECTED are terminal. REJECTED is a valid business outcome, not
an error to retry. Every write is conditional, so duplicate or out-of-order
deliveries cannot move a document backwards or finalize it twice.
"""

from __future__ import annotations

import hashlib
import re
import time
from typing import Any

from botocore.exceptions import ClientError

PENDING_UPLOAD = "PENDING_UPLOAD"
QUEUED = "QUEUED"
PROCESSING = "PROCESSING"
VERIFIED = "VERIFIED"
REJECTED = "REJECTED"
RETRYABLE_FAILURE = "RETRYABLE_FAILURE"
TERMINAL = {VERIFIED, REJECTED}
CLAIMABLE = [PENDING_UPLOAD, QUEUED, PROCESSING, RETRYABLE_FAILURE]
RETENTION_SECONDS = 30 * 24 * 3600

_ASSUMED_ROLE = re.compile(r"^arn:(aws[\w-]*):sts::(\d{12}):assumed-role/([^/]+)/.+$")


def normalize_principal(arn: str) -> str:
    """Map an STS session ARN to its role ARN so every session of a role is one owner."""
    m = _ASSUMED_ROLE.match(arn)
    if m:
        partition, account, role = m.groups()
        return f"arn:{partition}:iam::{account}:role/{role}"
    return arn


def owner_id(principal_arn: str) -> str:
    """Stable opaque owner key. Keeps ARNs and account IDs out of keys and logs."""
    return hashlib.sha256(normalize_principal(principal_arn).encode()).hexdigest()[:20]


def pk(owner: str, document_id: str) -> str:
    return f"DOC#{owner}#{document_id}"


def object_key(owner: str, document_id: str, digest: str) -> str:
    # Deterministic and content-addressed: a retry writes the same key, and a
    # different payload for the same document can never reuse it.
    return f"incoming/{owner}/{document_id}/{digest}.json"


def parse_object_key(key: str) -> tuple[str, str, str] | None:
    parts = key.split("/")
    if len(parts) != 4 or parts[0] != "incoming" or not parts[3].endswith(".json"):
        return None
    return parts[1], parts[2], parts[3][: -len(".json")]


def _is_conditional_failure(exc: ClientError) -> bool:
    return exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException"


class StateStore:
    def __init__(self, table: Any) -> None:
        self.table = table

    def get(self, key: str) -> dict[str, Any] | None:
        return self.table.get_item(Key={"pk": key}, ConsistentRead=True).get("Item")

    def create_pending(
        self, *, owner: str, document_id: str, event_id: str, digest: str, key: str
    ) -> tuple[bool, dict[str, Any]]:
        """Create the record once. Returns (created, item); item is the stored one."""
        now = int(time.time())
        item = {
            "pk": pk(owner, document_id),
            "owner_id": owner,
            "document_id": document_id,
            "event_id": event_id,
            "digest": digest,
            "object_key": key,
            "status": PENDING_UPLOAD,
            "version": 1,
            "attempts": 0,
            "created_at": now,
            "created_at_ms": int(time.time() * 1000),
            "updated_at": now,
            "expires_at": now + RETENTION_SECONDS,
        }
        try:
            self.table.put_item(Item=item, ConditionExpression="attribute_not_exists(pk)")
            return True, item
        except ClientError as exc:
            if not _is_conditional_failure(exc):
                raise
        existing = self.get(item["pk"])
        if existing is None:  # deleted between the two calls; extremely unlikely
            raise RuntimeError("state record vanished during create")
        return False, existing

    def mark_queued(self, key: str) -> bool:
        """PENDING_UPLOAD -> QUEUED. False if the worker already moved it on."""
        try:
            self.table.update_item(
                Key={"pk": key},
                UpdateExpression="SET #s = :queued, version = version + :one, updated_at = :now",
                ConditionExpression="#s = :pending",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={
                    ":queued": QUEUED,
                    ":pending": PENDING_UPLOAD,
                    ":one": 1,
                    ":now": int(time.time()),
                },
            )
            return True
        except ClientError as exc:
            if _is_conditional_failure(exc):
                return False
            raise

    def claim(self, key: str, digest: str) -> dict[str, Any] | None:
        """Move a non-terminal record with the expected digest to PROCESSING.

        Returns the updated item, or None when the record is terminal, missing
        or bound to another digest (then there is nothing to do).
        """
        try:
            resp = self.table.update_item(
                Key={"pk": key},
                UpdateExpression=(
                    "SET #s = :processing, version = version + :one, "
                    "attempts = attempts + :one, updated_at = :now"
                ),
                ConditionExpression="attribute_exists(pk) AND digest = :digest AND #s IN (:a, :b, :c, :d)",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={
                    ":processing": PROCESSING,
                    ":digest": digest,
                    ":one": 1,
                    ":now": int(time.time()),
                    ":a": CLAIMABLE[0],
                    ":b": CLAIMABLE[1],
                    ":c": CLAIMABLE[2],
                    ":d": CLAIMABLE[3],
                },
                ReturnValues="ALL_NEW",
            )
            return resp["Attributes"]
        except ClientError as exc:
            if _is_conditional_failure(exc):
                return None
            raise

    def finalize(self, key: str, version: int, status: str, reason: str | None) -> bool:
        """PROCESSING -> VERIFIED/REJECTED, only for the claim we hold."""
        if status not in TERMINAL:
            raise ValueError(f"not a terminal status: {status}")
        names = {"#s": "status"}
        values: dict[str, Any] = {
            ":final": status,
            ":processing": PROCESSING,
            ":v": version,
            ":one": 1,
            ":now": int(time.time()),
            ":now_ms": int(time.time() * 1000),
        }
        expr = (
            "SET #s = :final, version = version + :one, updated_at = :now, "
            "finalized_at = :now, finalized_at_ms = :now_ms"
        )
        if reason:
            expr += ", reason = :reason"
            values[":reason"] = reason
        try:
            self.table.update_item(
                Key={"pk": key},
                UpdateExpression=expr,
                ConditionExpression="#s = :processing AND version = :v",
                ExpressionAttributeNames=names,
                ExpressionAttributeValues=values,
            )
            return True
        except ClientError as exc:
            if _is_conditional_failure(exc):
                return False
            raise

    def mark_retryable(self, key: str, version: int, error: str) -> bool:
        try:
            self.table.update_item(
                Key={"pk": key},
                UpdateExpression=(
                    "SET #s = :retry, version = version + :one, updated_at = :now, last_error = :err"
                ),
                ConditionExpression="#s = :processing AND version = :v",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={
                    ":retry": RETRYABLE_FAILURE,
                    ":processing": PROCESSING,
                    ":v": version,
                    ":one": 1,
                    ":now": int(time.time()),
                    ":err": error[:200],
                },
            )
            return True
        except ClientError as exc:
            if _is_conditional_failure(exc):
                return False
            raise

    def record_replay(self, key: str, operator: str) -> dict[str, Any] | None:
        """Audit an operator replay of a non-terminal record."""
        try:
            resp = self.table.update_item(
                Key={"pk": key},
                UpdateExpression=(
                    "SET replay_count = if_not_exists(replay_count, :zero) + :one, "
                    "last_replay_by = :op, last_replay_at = :now"
                ),
                ConditionExpression="attribute_exists(pk) AND NOT #s IN (:v, :r)",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={
                    ":zero": 0,
                    ":one": 1,
                    ":op": operator,
                    ":now": int(time.time()),
                    ":v": VERIFIED,
                    ":r": REJECTED,
                },
                ReturnValues="ALL_NEW",
            )
            return resp["Attributes"]
        except ClientError as exc:
            if _is_conditional_failure(exc):
                return None
            raise
