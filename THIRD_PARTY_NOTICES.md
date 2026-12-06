# Third-party notices

No third-party source code is copied into this repository.

| Component | Use | License | Notes |
|---|---|---|---|
| boto3 / botocore | Runtime (provided by the Lambda runtime), test vector generation | Apache-2.0 | Not vendored. `tools/gen_sigv4_vectors.py` calls botocore's `SigV4Auth` to produce reference signatures. |
| moto | Tests only | Apache-2.0 | Not vendored. |
| k6 jslib aws (`signature.js` 0.14.0) | Load test, imported at run time | Apache-2.0 | Loaded from jslib.k6.io, not vendored. |
| JUnit 4.13.2 | Tests only | EPL-1.0 | Maven dependency. |
| GitHub Actions (checkout, setup-*, upload-artifact, codeql, configure-aws-credentials) | CI | MIT / Apache-2.0 | Pinned by commit SHA. |
| Gitleaks container | CI | MIT | Pinned by image digest. |

Design references (ideas, not code): AWS Well-Architected REL04-BP04 (idempotent mutations), AWS Lambda
documentation on SQS partial batch responses, Google SRE workbook (monitoring). Conceptual practice ideas came from
bregman-arie/devops-exercises; no exercise text, solutions or diagrams are reproduced here.
