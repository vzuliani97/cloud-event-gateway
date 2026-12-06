# ADR 0003: IAM (SigV4) for callers, OIDC for deployment, no static keys

Status: accepted (2026-12-06)

## Context
The API must not offer an open write endpoint. CI must deploy without long-lived AWS keys.

## Decision
- Callers sign requests with SigV4 using short-lived role sessions. API Gateway authorizes each route with
  `execute-api:Invoke` (producer: submit and status; operator: replay only). The handler re-checks the role
  (defense in depth) and derives the owner from the principal.
- The Java client implements SigV4 with the JDK only; botocore-generated vectors keep both implementations equal.
- GitHub Actions deploys through OIDC into one role trusted only for this owner ID, these repositories and the
  protected `aws-sandbox` environment. A permissions boundary caps that role and every role it creates.

## Alternatives considered
- API keys: shared secret, no per-caller identity, not an authorization mechanism.
- Cognito/JWT authorizer: suited to end users; this API serves machine producers inside one account.

## Consequences
Callers need AWS credentials. Cross-account producers would need a role-trust change and a second review.
GitHub's immutable OIDC subject format for new repositories (owner@id/repo@id) is accepted alongside the classic
format.
