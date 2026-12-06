# ADR 0001: Idempotency through conditional state transitions

Status: accepted (2026-12-06)

## Context
EventBridge and SQS deliver at least once. Producers retry when a response is lost. A verified invoice must be
recorded once, and a retry must return the same answer, not create new work.

## Decision
- Idempotency key = authenticated producer (opaque `owner_id`) + `document_id`. The SHA-256 of the canonical
  content binds the key to one payload; the same key with other content returns 409.
- Every DynamoDB write is conditional and bumps a `version`. Terminal states (VERIFIED, REJECTED) accept no
  further transition. The worker finalizes only with the version it claimed.
- The S3 key is content-addressed (`incoming/<owner>/<document>/<digest>.json`) and written with
  `If-None-Match: *`, so a retry rewrites nothing.
- No exactly-once claim: delivery stays at-least-once; effects are made idempotent.

## Alternatives considered
- SQS FIFO with deduplication: 5-minute window only, lower throughput, and it does not cover producer retries
  hours later.
- Powertools idempotency utility: good fit, but its persistence record is keyed on the payload and would hide
  the business rule (same ID, different content = conflict). Kept the explicit state machine instead.

## Consequences
Duplicate deliveries cost one conditional write each. Every new state needs an explicit allowed-from list.
