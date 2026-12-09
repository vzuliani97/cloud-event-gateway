# Cloud Event Gateway

[![ci](https://github.com/vzuliani97/cloud-event-gateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/vzuliani97/cloud-event-gateway/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/vzuliani97/cloud-event-gateway/badge)](https://scorecard.dev/viewer/?uri=github.com/vzuliani97/cloud-event-gateway)
[![release](https://img.shields.io/github/v/release/vzuliani97/cloud-event-gateway?label=release)](https://github.com/vzuliani97/cloud-event-gateway/releases)
[![provenance](https://img.shields.io/badge/provenance-GitHub%20attestations-2ea44f)](docs/runbooks/deploy-and-teardown.md#supply-chain)
[![game day](https://img.shields.io/badge/game%20day-PASS-2ea44f)](docs/game-day-2026-12-06.md)

Secure asynchronous document ingestion on AWS: a personal portfolio project, built and run in my own sandbox
account with synthetic invoices. It is not deployed for any employer or customer.

A billing system hands off documents (here, synthetic invoices modeled on the Yamesi project) and needs three
guarantees: only known producers can submit, a stored document is exactly what was sent, and retries or duplicate
deliveries never produce a second outcome. This service provides those guarantees and shows how they are tested.

**Run it:** `make check` runs every local test with no AWS account (ruff, pytest with moto, cfn-lint, Checkov);
`make java` runs the Java client's tests. Deploying needs the sandbox; see [Deploy](#deploy-sandbox-only).

**Proof on AWS:** 300 signed requests at p95 110 ms; 100 duplicate submissions processed once; game day alarm in 98 s
with nothing lost ([report](docs/game-day-2026-12-06.md)) · **Breakout:** the account's guardrails attacked from this
repository's deploy role, 11 of 18 escalation paths found and closed, 0 of 18 after the fix
([report](docs/breakout.md)) · **tests:** 61 Python tests (moto, Hypothesis fuzzing) plus JUnit tests for the Java client.

## Status

| Area | State |
|---|---|
| Code, unit/contract/negative/template/fuzz tests (moto, Hypothesis) | Done: 61 tests |
| Java SigV4 client vs botocore vectors | Done: 6 JUnit tests |
| CloudFormation (cfn-lint, Checkov) | Done: 0 failed checks, every skip justified inline |
| AWS deployment and live smoke test | Done in us-east-2: 12/12 checks PASS |
| 100 documents × 2 submissions on AWS | Done: 100 VERIFIED, 0 server errors, HTTP p95 97.5 ms, end-to-end p95 23.6 s (one run) |
| Game day on AWS | Done: worker alarm at 98 s, DLQ alarm at 701 s, 20/20 documents VERIFIED after redrive, no duplicate effects ([record](docs/game-day-2026-12-06.md)) |
| Teardown | Done once (2026-12-06): stack deleted, residual inventory checked |
| Supply chain | Reproducible Lambda zip (same digest on the runner and locally), CycloneDX SBOM, signed provenance; deploy refuses unverified packages; tampered and wrong-signer packages rejected in CI |
| Fuzzing | Hypothesis found that deeply nested JSON crashed the parser (HTTP 500); fixed, now a 400 with regression tests |
| k6 load run on AWS | Done: 300 SigV4-signed submits at 5/s, 100% accepted, 0 dropped; HTTP p95 110 ms, p99 187 ms; async end-to-end p50 2.8 s, p95 4.1 s, p99 21.0 s; 300/300 VERIFIED ([run](https://github.com/vzuliani97/cloud-event-gateway/actions/runs/47838719323)) |
| Redeploy (release v0.2.0, attested package) | Done 2026-12-07, smoke test PASS; the stack stays up until its ExpiresAt tag (2027-01-07) |

`evidence/index.json` lists each claim with its command, result and limitations. Nothing marked NOT_RUN is
claimed anywhere else.

## Architecture

![Architecture](docs/img/architecture.png)

```mermaid
flowchart TD
  J[Java 21 client / synthetic invoice] -->|SigV4| A[HTTP API, IAM auth]
  A --> L[API Lambda]
  L -->|conditional create| DB[(DynamoDB state, CMK)]
  L -->|If-None-Match, content-addressed key| S[(S3, SSE-KMS, versioned)]
  S --> EB[EventBridge rule: incoming/ only]
  EB --> Q[SQS, CMK]
  Q --> W[Worker Lambda, partial batch failures]
  W -->|versioned conditional transition| DB
  Q --> DLQ[Processing DLQ + alarm]
  EB --> EDLQ[Delivery DLQ + alarm]
  W --> CW[Structured logs, EMF metrics, alarms]
```

State machine: `PENDING_UPLOAD → QUEUED → PROCESSING → VERIFIED | REJECTED`, with `RETRYABLE_FAILURE` for
infrastructure errors. REJECTED is a business outcome (for example, a tampered object), never a retry loop.

## Design decisions

- [ADR 0001](docs/adr/0001-idempotency-with-conditional-state.md): idempotency through conditional state
  transitions. Delivery is at-least-once; effects are idempotent. There is no exactly-once claim.
- [ADR 0002](docs/adr/0002-no-atomic-s3-dynamodb.md): no atomic S3 + DynamoDB write. Each crash point is
  recoverable and tested.
- [ADR 0003](docs/adr/0003-iam-sigv4-and-oidc.md): IAM/SigV4 for callers, OIDC for CI, no static keys.
- [Threat model](docs/threat-model.md): STRIDE register, with every control linked to a test.

## API

| Route | Who | Result |
|---|---|---|
| `POST /documents` | producer role | 202 accepted · 200 duplicate (same content) · 409 same ID, other content · 400 contract error · 413 > 64 KiB |
| `GET /documents/{id}` | producer role | own documents only; others look like 404 |
| `POST /ops/documents/{owner}/{id}/replay` | operator role | audited re-enqueue of a non-final document; 409 if final |

Documents use integer minor units (no floats), declare a SHA-256 over a canonical JSON form (sorted keys, no
whitespace) and are re-verified by the worker against the digest stored at acceptance.

## Run locally

```bash
pip install --require-hashes -r requirements/dev.txt
make check            # ruff, pytest (moto), vector drift check, cfn-lint, Checkov
make java             # JUnit; needs Maven Central
python tools/fixtures.py --count 3
```

## Deploy (sandbox only)

1. Deploy `bootstrap/portfolio-bootstrap.yaml` once from the console. It creates the GitHub OIDC role (pinned to
   owner ID, repository and the protected `aws-sandbox` environment), a permissions boundary (one region, no
   billing or org access, no NAT, CloudHSM or large instances), an encrypted state/artifact bucket and a budget
   with alerts at USD 5, 10 and 15.
2. Set the environment variables listed in the bootstrap outputs.
3. Run the `deploy` workflow. It deploys with mandatory tags (`Project`, `Environment`, `Owner`, `ExpiresAt`,
   `RunId`) and runs the live smoke test. Tear down with `action=destroy` the same day.

See [deploy and teardown](docs/runbooks/deploy-and-teardown.md), [DLQ runbook](docs/runbooks/dlq.md) and the
[game day](docs/runbooks/game-day.md).

## Cost

Planned gross spend for one deploy-test-destroy session is under USD 3, before credits. Lambda, SQS, DynamoDB
on-demand and EventBridge stay within free usage at this volume. The paid items are the KMS key (USD 1/month,
prorated, 7-day deletion window), a few EMF custom metrics while the stack runs, and CloudWatch Logs. Budgets alert
but do not stop spending, and billing data lags; real cost is recorded only once Cost Explorer shows it.

## Limits

- Single region, single account, synthetic data. No PCI DSS scope, no cardholder data, no compliance claim.
- One CMK for every store (budget). No CloudTrail data events.
- The checksum proves integrity against the stored digest. It does not authenticate the producer; IAM does.
- API throttling bounds cost, not a determined caller with valid credentials.

## Credits

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). `evidence/index.json` records what has actually been run.
