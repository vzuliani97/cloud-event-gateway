# Runbook: deploy, verify, tear down

Prerequisites (once): the portfolio bootstrap stack is deployed by hand and the GitHub environment `aws-sandbox`
(with required reviewer) has the variables `AWS_DEPLOY_ROLE_ARN`, `ARTIFACT_BUCKET`, `PERMISSIONS_BOUNDARY_ARN`, `AWS_REGION`.

## Deploy
Actions → deploy → `action=deploy`, `expires_at=<UTC date>`. Approve the environment. The job packages the code,
deploys the stack with the mandatory tags and runs `tools/live.py smoke`. The report is a job artifact.

## Optional measurements (cost: cents)
```
python tools/live.py bulk --count 100 --concurrency 8 --out reports/bulk.json
k6 run -e API_URL=<ApiUrl> -e RATE=5 -e DURATION=30s perf/load.js     # with producer-role credentials
```

## Tear down (same day)
Actions → deploy → `action=destroy`. The job empties the versioned bucket (only if tagged for this project),
deletes the stack and waits. Afterwards:
- KMS key: pending deletion for 7 days (USD 1/month prorated until then).
- Check nothing is left: `aws resourcegroupstaggingapi get-resources --region <AWS_REGION> --tag-filters Key=Project,Values=cloud-event-gateway`.
- Billing data lags. Record cost as "pending" until Cost Explorer shows the day.

## Supply chain
Deploys only use a released package. Running `release.yml` with a version `vX.Y.Z` (it creates the tag on that commit): it builds the Lambda zip
reproducibly (built twice, digests must match), generates a CycloneDX SBOM, signs build provenance with GitHub
artifact attestations, and proves in the same job that a tampered zip and a wrong signer workflow fail
verification. `deploy.yml` downloads the zip of the requested `release_tag`, runs
`gh attestation verify --signer-workflow .../release.yml`, and deploys exactly those bytes.
