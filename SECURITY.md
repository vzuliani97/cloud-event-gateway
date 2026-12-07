# Security policy

This is a personal portfolio project. It is deployed only to a dedicated sandbox AWS account, with synthetic
data, and the stack is torn down after each session.

## Reporting a vulnerability

Please report privately through GitHub's private vulnerability reporting:
https://github.com/vzuliani97/cloud-event-gateway/security/advisories/new

Do not open a public issue for a vulnerability, and do not test against any deployment you do not own.

## What to expect

- Acknowledgement within 5 business days.
- An assessment and, if confirmed, a fix or mitigation plan within 30 days.
- Credit in the release notes if you want it.

## Supported versions

Only the latest release is supported. Releases are built by `release.yml` with an SBOM and signed provenance;
verify a package with:

    gh attestation verify ceg-lambda.zip --repo vzuliani97/cloud-event-gateway \
      --signer-workflow vzuliani97/cloud-event-gateway/.github/workflows/release.yml
