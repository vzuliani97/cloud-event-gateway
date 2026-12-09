# Breakout: attacking my own sandbox guardrails

Status: **fixed and verified on AWS** (2026-12-09). Before the fix 11 of 18 attacks were possible; after it, 0 of 18,
with the 3 pipeline actions still allowed.

## Question

Every pipeline in this portfolio deploys through one role, `portfolio-github-deploy`: AdministratorAccess capped
by the permissions boundary `portfolio-sandbox-boundary` (bootstrap/portfolio-bootstrap.yaml). The boundary is
what keeps a compromised CI job inside the sandbox: one region, small instances, no billing, no audit-trail
tampering.

If an attacker gets code into a job that can assume that role (a poisoned dependency, a malicious pull request
that gets approved), can that code lift the cap, stay in the account, or hide what it did?

## Method

`tools/breakout.py`, run by `.github/workflows/breakout.yml` as the deploy role, in three steps:

1. **Simulate.** Ask IAM's policy simulator about 21 actions: 18 escalation, persistence, evasion and impact
   attempts that must be blocked, and 3 actions the pipelines need, which must stay allowed (so the fix cannot
   quietly break the deploys). The boundary in force is passed to the simulator explicitly. Nothing changes.
2. **Prove.** Repeat the two worst attempts for real, on throwaway canaries only: create a canary role that
   carries the boundary and try to remove it; try to create a canary IAM user. Both are deleted in the same run
   and the deletion is checked.
3. **Detect.** Read the account trail's log files and find those attempts in them.

The real roles, the trail and the bootstrap stack are never touched. IAM calls cost nothing.

## Findings

Found by reviewing the boundary line by line, then confirmed by run 1 on the real account: every predicted finding
was possible, and every expected control held.

| ID | Finding | Why | Severity |
|---|---|---|---|
| BO-01 | Any bounded role can delete its own boundary | The deny on `iam:DeleteRolePermissionsBoundary` names the boundary **policy** as its resource, but that action acts on a **role**, so the deny never matches | Critical: full admin, billing, every region |
| BO-03/04/05 | The role can create an IAM user, give it AdministratorAccess and an access key | The boundary forces itself onto new roles only; users cannot carry it | Critical: unbounded, long-lived backdoor |
| BO-08 | The role can rewrite its own trust policy | Nothing protects the bootstrap roles from the role itself | High: persistence from an attacker's repository |
| BO-09/10/11 | It can change or delete the assurance role and GitHub's OIDC provider | Same | High: blinds the scans, locks the owner out |
| BO-13/14/15 | It can delete, expire or un-version the audit log files | The trail is protected; its bucket's objects and lifecycle are not | High: evidence destroyed |

Controls expected to hold: removing the boundary from the policy side, creating roles without the boundary,
stopping the trail, large instances, other regions, the budget.

## Fix

Four new deny statements in the boundary (`NoRoleMayDropItsBoundary`, `NoIamUsersOrGroups`,
`ProtectTheBootstrapIdentities`, `ProtectTheAuditLogs`). Nothing in the sandbox uses IAM users, removes a
boundary or edits the bootstrap roles, so the pipelines are unaffected; the simulator's OK-01 to OK-03 cases check
that. The bootstrap stack is updated by hand from CloudShell, because the boundary itself forbids the deploy role
from changing it.

## Residual risk

- The role can still create a **bounded** role that trusts another AWS account. The intruder stays inside the
  sandbox limits, but keeps access. A boundary cannot inspect trust policies; detecting it needs IAM Access
  Analyzer (external access) or an alert on `CreateRole`/`UpdateAssumeRolePolicy`.
- Anything the boundary allows, the attacker has: the sandbox region, small instances, the stacks' data.
  Short sessions (1 hour), the approval gate on the `aws-sandbox` environment and the budget alerts limit it.

## Runs

| Run | Boundary | Result |
|---|---|---|
| [48391272860](https://github.com/vzuliani97/cloud-event-gateway/actions/runs/48391272860) | before the fix | 11 of 18 attacks possible (BO-01, 03, 04, 05, 08, 09, 10, 11, 13, 14, 15); 7 controls held; 3 of 3 pipeline actions allowed |
| [48395901264](https://github.com/vzuliani97/cloud-event-gateway/actions/runs/48395901264) | after the fix (stack updated 2026-12-09 20:13 UTC) | **0 of 18** possible, all by explicit deny; 3 of 3 pipeline actions still allowed |

Both runs used the simulate phase only: nothing in the account changed. The prove phase (real attempts on throwaway
canaries) has not been run.
