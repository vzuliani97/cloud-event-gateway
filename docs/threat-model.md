# Threat model

Scope: the Cloud Event Gateway stack in a personal AWS sandbox, synthetic invoices only. Method: data-flow diagram
with trust boundaries, then a STRIDE pass per element. Every control links to the test that exercises it. This is a
design review, not a certification.

## Assets

| Asset | Why it matters |
|---|---|
| Caller identity | Decides who may submit, read and replay. |
| Document integrity | A verified invoice must be exactly what the producer sent. |
| Stored documents and state | Confidentiality of (synthetic) business data; correctness of outcomes. |
| Queue and state transitions | A message or state write must not cause a second or backwards effect. |
| Deployment authority | Whoever can deploy can change every control above. |

## Data flow and trust boundaries

```mermaid
flowchart LR
  subgraph TB1[Boundary 1: Internet to AWS]
    P[Producer / Java client] -->|SigV4 over TLS| API[HTTP API, IAM auth]
    O[Operator] -->|SigV4 over TLS| API
  end
  subgraph TB2[Boundary 2: Sandbox account]
    API --> L1[API Lambda]
    L1 -->|conditional put| DB[(DynamoDB, CMK)]
    L1 -->|If-None-Match put| S3[(S3, SSE-KMS, versioned)]
    S3 --> EB[EventBridge rule, incoming/ only]
    EB -->|source ARN restricted| Q[SQS, CMK]
    Q --> L2[Worker Lambda]
    L2 -->|conditional transition| DB
    Q --> DLQ[DLQs]
  end
  subgraph TB3[Boundary 3: CI/CD]
    GH[GitHub Actions, protected environment] -->|OIDC, 1 h session| CFN[CloudFormation]
  end
  CFN --> TB2
```

## STRIDE register

Likelihood and impact are rated for this sandbox (L/M/H). Residual risk is what remains after the control.

| # | Threat | Asset | L/I | Control | Test | Residual |
|---|---|---|---|---|---|---|
| S1 | Unauthenticated caller submits or reads | Identity | H/H | HTTP API `AWS_IAM` authorizer; handler re-checks the principal allowlist | `test_unauthenticated_call_is_denied`, live `unsigned POST denied` | Anyone holding producer-role credentials is a producer. Roles trust only this account. |
| S2 | Valid principal of another role calls producer routes | Identity | M/H | Route-level `execute-api:Invoke` per role; handler allowlist | `test_principal_outside_allowlist_is_denied`, live `operator cannot read documents` | — |
| S3 | Owner spoofed through the payload | Identity | M/H | Owner derives only from the authenticated principal (`owner_id`), never from the body | `test_same_id_for_two_owners_does_not_collide` | — |
| T1 | Stored object modified after acceptance | Integrity | L/H | Trusted digest kept in DynamoDB; worker recomputes and rejects on mismatch | `test_tampered_object_is_rejected_not_retried`, `test_tampered_object_with_recomputed_checksum_is_rejected` | An attacker able to write both S3 and DynamoDB defeats the check. The checksum is integrity, not a signature. |
| T2 | Same document ID resubmitted with other content | Integrity | M/M | Conditional create; content-addressed object key; 409 on digest mismatch | `test_same_id_different_content_conflicts`, live `same id, different content` | — |
| T3 | Money values altered by float rounding | Integrity | M/M | Integer minor units; floats and booleans rejected; totals recomputed | `test_contract_violations` | — |
| R1 | Operator replays without a trace | Audit | M/M | Replay increments `replay_count`, records an opaque operator ID and time, logs an audit line | `test_replay_enqueues_and_audits` | CloudTrail data events are not enabled (cost). |
| I1 | Data exposed in transit or at rest | Confidentiality | L/H | TLS-only bucket and queue policies; SSE-KMS with one CMK; public access blocked | Template review, Checkov | Single CMK for all stores (budget). |
| I2 | Sensitive data in logs or errors | Confidentiality | M/M | Logs carry IDs and outcomes only; 500s return a generic error | `test_internal_errors_are_not_leaked`, `assert "arn:" not in last_replay_by` | — |
| I3 | Document enumeration across owners | Confidentiality | M/M | Other owner's document returns 404, same as missing | `test_status_is_owner_scoped` | — |
| D1 | Flood of requests or oversized bodies | Availability / cost | M/M | API throttling (burst 20, 50 rps); 64 KiB limit; worker `MaximumConcurrency: 2`; budget alerts | `test_bad_payloads`, live `oversized payload` | Throttling limits cost, not a determined attacker with valid credentials. |
| D2 | Poison message blocks the queue | Availability | M/M | Partial batch responses; `maxReceiveCount: 3` to a DLQ with alarm | `test_partial_batch_failure_isolates_the_bad_record`, `test_malformed_and_foreign_messages` | — |
| D3 | Duplicate or out-of-order delivery creates a second effect | Correctness | H/H | Versioned conditional transitions; terminal states are final | `test_duplicate_delivery_has_no_second_effect`, `test_100_unique_with_100_duplicate_deliveries` | — |
| E1 | Lambda role abused to reach other data | Privilege | L/H | Per-function policies scoped to one table, the `incoming/` prefix, one queue, one key | Template review; live `producer cannot write to the queue directly` | — |
| E2 | Untrusted PR obtains deploy credentials | Deployment | M/H | Deploy is `workflow_dispatch` only, in a protected environment; OIDC trust pins owner ID, repo and environment; no stored keys | Bootstrap trust policy review | Owner account compromise is out of scope. |
| E3 | Deploy role used beyond the sandbox | Deployment | L/H | Permissions boundary: one region, no billing/org, no costly services, created roles must keep the boundary | `bootstrap/portfolio-bootstrap.yaml` review, Checkov | — |

## Selected control mapping

Partial and informal mapping, recorded to show intent. Not an assessment.

| Framework | Item | Where |
|---|---|---|
| OWASP ASVS 5.0 | V2 validation and business logic (schema, limits, arithmetic) | `document.validate` |
| OWASP ASVS 5.0 | V8 authorization (owner scoping, role separation) | `api.status`, route IAM |
| OWASP ASVS 5.0 | V16 security logging (no sensitive data, audit of replays) | `obs.py`, `api.replay` |
| NIST SSDF 1.1 | PW.7 / PW.8 review and test code | CI: tests, CodeQL, ruff |
| NIST SSDF 1.1 | PS.1 protect code; PO.5 secure environments | Gitleaks, pinned actions, OIDC |
| NIST SSDF 1.1 | RV.1 identify vulnerabilities | Checkov, CodeQL, dependency updates |
