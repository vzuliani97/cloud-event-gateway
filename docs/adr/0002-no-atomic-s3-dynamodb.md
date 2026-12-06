# ADR 0002: No atomic write across S3 and DynamoDB; recover instead

Status: accepted (2026-12-06)

## Context
Ingest writes a state record and an object. AWS offers no transaction spanning both services.

## Decision
Order the writes and make every intermediate state recoverable:
1. Conditional create of the state record as `PENDING_UPLOAD` with the expected digest.
2. Conditional put of the object.
3. `PENDING_UPLOAD -> QUEUED`, then answer 202.

Crash after step 1: the producer's retry finds `PENDING_UPLOAD` with the same digest and completes the upload.
Crash after step 2: the S3 event reaches the worker, which may claim a `PENDING_UPLOAD` record when the object
exists and its digest matches. If neither happens, an operator replay (or a reconciliation sweep) re-enqueues it.
The API returns 202 only after the object is durable and the state is acknowledged.

## Alternatives considered
- Transactional outbox (DynamoDB Streams + EventBridge Pipes): stronger ordering but more moving parts and cost
  for this scope.
- Writing the object first: leaves orphan objects that the worker cannot attribute to a state record.

## Consequences
A record can stay `PENDING_UPLOAD` if the producer never retries. The status API exposes it and the runbook
covers the sweep. Tested in `test_retry_repairs_crash_between_state_and_object` and
`test_worker_can_win_race_with_ingest`.
