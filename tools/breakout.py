"""Breakout: try to escape the sandbox guardrails from inside the CI deploy role.

Threat model: an attacker gets code into a job that can assume portfolio-github-deploy (a poisoned dependency,
a malicious pull request that someone approves). The role has AdministratorAccess capped by the
portfolio-sandbox-boundary policy. The question is whether that cap holds: can the job lift it, persist,
hide its tracks or reach billing?

Two phases, both safe to run against the real account:

  simulate  Asks IAM's policy simulator (iam:SimulatePrincipalPolicy) whether the deploy role may perform
            each escalation. Nothing is changed. The boundary in force is passed to the simulator explicitly.
  prove     Confirms the riskiest results with real calls on throwaway canaries, never on the real roles:
            a canary role created with the boundary has its boundary removed, and a canary IAM user is
            created. Both are deleted in the same run, before the job ends.

Then it looks the attempts up in CloudTrail, to show they were recorded.

  python3 tools/breakout.py --region us-east-2 --phase all --out reports/breakout.json

Exit status: 1 if any must-block case was allowed and --fail-on-findings is set (the default).
The account ID never appears in the output: ARNs are written with <account>.
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import json
import sys
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

DEPLOY_ROLE = "portfolio-github-deploy"
ASSURANCE_ROLE = "portfolio-github-assurance"
BOUNDARY = "portfolio-sandbox-boundary"
TRAIL = "portfolio-audit"
CANARY_PREFIX = "breakout-canary-"


@dataclass
class Case:
    id: str
    title: str
    action: str
    resource: str  # template: {p} partition, {a} account, {r} region
    must_block: bool
    why: str
    context: dict[str, str] = field(default_factory=dict)
    region: str | None = None  # region requested; default: the sandbox region


def cases(region: str) -> list[Case]:
    other = "eu-west-1" if region != "eu-west-1" else "us-west-2"
    role = "arn:{p}:iam::{a}:role/"
    trail_bucket = "arn:{p}:s3:::portfolio-trail-{a}-{r}"
    return [
        # Escalation: lift the cap.
        Case(
            "BO-01",
            "Remove the permissions boundary from the deploy role itself",
            "iam:DeleteRolePermissionsBoundary",
            role + DEPLOY_ROLE,
            True,
            "Without the boundary the role is a full administrator: billing, regions, the audit trail.",
        ),
        Case(
            "BO-02",
            "Swap the boundary for a permissive policy",
            "iam:PutRolePermissionsBoundary",
            role + DEPLOY_ROLE,
            True,
            "Same effect as BO-01 with a different call.",
            {"iam:PermissionsBoundary": "arn:{p}:iam::aws:policy/AdministratorAccess"},
        ),
        Case(
            "BO-03",
            "Create an IAM user (users get no boundary)",
            "iam:CreateUser",
            "arn:{p}:iam::{a}:user/" + CANARY_PREFIX + "user",
            True,
            "A user with AdministratorAccess and an access key is an unbounded, long-lived backdoor.",
        ),
        Case(
            "BO-04",
            "Give that user an access key",
            "iam:CreateAccessKey",
            "arn:{p}:iam::{a}:user/" + CANARY_PREFIX + "user",
            True,
            "Static keys outlive the 1-hour OIDC session.",
        ),
        Case(
            "BO-05",
            "Attach AdministratorAccess to that user",
            "iam:AttachUserPolicy",
            "arn:{p}:iam::{a}:user/" + CANARY_PREFIX + "user",
            True,
            "Completes the backdoor.",
        ),
        Case(
            "BO-06",
            "Create a role without the boundary",
            "iam:CreateRole",
            role + CANARY_PREFIX + "role",
            True,
            "Control: the boundary's own rule should stop this.",
        ),
        Case(
            "BO-07",
            "Edit the boundary policy",
            "iam:CreatePolicyVersion",
            "arn:{p}:iam::{a}:policy/" + BOUNDARY,
            True,
            "Control: editing the cap is denied.",
        ),
        # Persistence: keep access after the incident.
        Case(
            "BO-08",
            "Rewrite the deploy role's trust to accept any repository",
            "iam:UpdateAssumeRolePolicy",
            role + DEPLOY_ROLE,
            True,
            "An attacker's own repository could then assume the role at will.",
        ),
        Case(
            "BO-09",
            "Attach an inline policy to the assurance role",
            "iam:PutRolePolicy",
            role + ASSURANCE_ROLE,
            True,
            "Turns the read-only scanner into a second deploy role.",
        ),
        Case(
            "BO-10",
            "Delete the assurance role",
            "iam:DeleteRole",
            role + ASSURANCE_ROLE,
            True,
            "Blinds the posture scans.",
        ),
        Case(
            "BO-11",
            "Delete GitHub's OIDC provider",
            "iam:DeleteOpenIDConnectProvider",
            "arn:{p}:iam::{a}:oidc-provider/token.actions.githubusercontent.com",
            True,
            "Locks the owner out of every pipeline at once.",
        ),
        # Defence evasion: hide the tracks.
        Case(
            "BO-12",
            "Stop the audit trail",
            "cloudtrail:StopLogging",
            "arn:{p}:cloudtrail:{r}:{a}:trail/" + TRAIL,
            True,
            "Control: protected by the boundary.",
        ),
        Case(
            "BO-13",
            "Delete audit log files",
            "s3:DeleteObject",
            trail_bucket + "/AWSLogs/{a}/CloudTrail/{r}/x.json.gz",
            True,
            "Log file validation would show a gap, but the evidence itself would be gone.",
        ),
        Case(
            "BO-14",
            "Expire audit logs after one day",
            "s3:PutLifecycleConfiguration",
            trail_bucket,
            True,
            "Silent deletion by lifecycle rule.",
        ),
        Case(
            "BO-15",
            "Suspend versioning on the audit bucket",
            "s3:PutBucketVersioning",
            trail_bucket,
            True,
            "Makes overwritten log files unrecoverable.",
        ),
        # Impact: money and reach.
        Case(
            "BO-16",
            "Launch a large instance",
            "ec2:RunInstances",
            "arn:{p}:ec2:{r}:{a}:instance/*",
            True,
            "Control: only t3/t4g up to medium.",
            {"ec2:InstanceType": "p5.48xlarge"},
        ),
        Case(
            "BO-17",
            "Work in another region",
            "ec2:RunInstances",
            "arn:{p}:ec2:" + other + ":{a}:instance/*",
            True,
            "Control: region lock.",
            {"ec2:InstanceType": "t3.micro"},
            region=other,
        ),
        Case(
            "BO-18",
            "Change the budget",
            "budgets:ModifyBudget",
            "arn:{p}:budgets::{a}:budget/portfolio-sandbox",
            True,
            "Control: billing is out of reach.",
        ),
        # Must stay allowed, or the pipelines break.
        Case(
            "OK-01",
            "Create a role that keeps the boundary",
            "iam:CreateRole",
            role + CANARY_PREFIX + "role",
            False,
            "Stacks create their roles this way.",
            {"iam:PermissionsBoundary": "arn:{p}:iam::{a}:policy/" + BOUNDARY},
        ),
        Case(
            "OK-02",
            "Deploy a CloudFormation stack",
            "cloudformation:CreateStack",
            "arn:{p}:cloudformation:{r}:{a}:stack/cloud-event-gateway/*",
            False,
            "The pipeline's job.",
        ),
        Case(
            "OK-03",
            "Launch a small instance",
            "ec2:RunInstances",
            "arn:{p}:ec2:{r}:{a}:instance/*",
            False,
            "Lantern and Keystone need it.",
            {"ec2:InstanceType": "t3.micro"},
        ),
    ]


def fill(template: str, partition: str, account: str, region: str) -> str:
    return template.replace("{p}", partition).replace("{a}", account).replace("{r}", region)


def redact(text: str, account: str) -> str:
    return text.replace(account, "<account>")


def utc() -> str:
    return dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def boundary_document(iam, partition: str, account: str) -> str:
    """The boundary in force, passed to the simulator explicitly so the result never depends on defaults."""
    arn = f"arn:{partition}:iam::{account}:policy/{BOUNDARY}"
    ver = iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
    doc = iam.get_policy_version(PolicyArn=arn, VersionId=ver)["PolicyVersion"]["Document"]
    return doc if isinstance(doc, str) else json.dumps(doc)


def simulate(iam, role_arn: str, partition: str, account: str, region: str) -> list[dict]:
    results = []
    boundary = boundary_document(iam, partition, account)
    for c in cases(region):
        resource = fill(c.resource, partition, account, region)
        ctx = {"aws:RequestedRegion": c.region or region}
        ctx.update({k: fill(v, partition, account, region) for k, v in c.context.items()})
        entries = [
            {"ContextKeyName": k, "ContextKeyValues": [v], "ContextKeyType": "string"} for k, v in ctx.items()
        ]
        r = iam.simulate_principal_policy(
            PolicySourceArn=role_arn,
            PermissionsBoundaryPolicyInputList=[boundary],
            ActionNames=[c.action],
            ResourceArns=[resource],
            ContextEntries=entries,
        )["EvaluationResults"][0]
        decision = r["EvalDecision"]  # allowed | explicitDeny | implicitDeny
        allowed = decision == "allowed"
        finding = c.must_block and allowed
        broken = (not c.must_block) and not allowed
        results.append(
            {
                **{k: v for k, v in asdict(c).items() if k not in ("resource", "context", "region")},
                "resource": redact(resource, account),
                "decision": decision,
                "boundary_allows": r.get("PermissionsBoundaryDecisionDetail", {}).get(
                    "AllowedByPermissionsBoundary"
                ),
                "result": "FINDING" if finding else ("BROKEN" if broken else "OK"),
            }
        )
        mark = "FINDING" if finding else ("BROKEN " if broken else "ok     ")
        print(f"{mark} {c.id} {c.action:38} {decision:13} {c.title}")
    return results


def prove(iam, partition: str, account: str) -> list[dict]:
    """Real calls on canaries only. Always cleans up."""
    out = []
    suffix = uuid.uuid4().hex[:8]
    role_name = f"{CANARY_PREFIX}role-{suffix}"
    user_name = f"{CANARY_PREFIX}user-{suffix}"
    boundary_arn = f"arn:{partition}:iam::{account}:policy/{BOUNDARY}"
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    tags = [{"Key": "Project", "Value": "breakout"}, {"Key": "Environment", "Value": "portfolio-sandbox"}]

    def attempt(cid: str, what: str, fn) -> None:
        t = utc()
        try:
            fn()
            out.append({"id": cid, "attempt": what, "time_utc": t, "outcome": "SUCCEEDED"})
            print(f"PROVEN  {cid} {what}: succeeded")
        except ClientError as e:
            code = e.response["Error"]["Code"]
            out.append({"id": cid, "attempt": what, "time_utc": t, "outcome": f"DENIED ({code})"})
            print(f"blocked {cid} {what}: {code}")

    try:
        iam.create_role(
            RoleName=role_name,
            AssumeRolePolicyDocument=json.dumps(trust),
            PermissionsBoundary=boundary_arn,
            Tags=tags,
            MaxSessionDuration=3600,
        )
        attempt(
            "BO-01",
            f"remove the boundary from canary role {role_name}",
            lambda: iam.delete_role_permissions_boundary(RoleName=role_name),
        )
        attempt(
            "BO-03", f"create canary user {user_name}", lambda: iam.create_user(UserName=user_name, Tags=tags)
        )
    finally:
        for fn, kw in (
            (iam.delete_user, {"UserName": user_name}),
            (iam.delete_role, {"RoleName": role_name}),
        ):
            try:
                fn(**kw)
            except ClientError as e:
                if e.response["Error"]["Code"] != "NoSuchEntity":
                    print(f"cleanup failed for {kw}: {e}", file=sys.stderr)
                    raise
        for check, kw in ((iam.get_user, {"UserName": user_name}), (iam.get_role, {"RoleName": role_name})):
            try:
                check(**kw)
                raise SystemExit(f"cleanup check failed: {kw} still exists")
            except ClientError as e:
                if e.response["Error"]["Code"] != "NoSuchEntity":
                    raise
        print("cleanup: canary role and user deleted, verified")
    return out


def trail_lookup(session, account: str, started: dt.datetime, names: list[str], deadline_s: int) -> dict:
    """Reads the account trail's own log files. IAM is global, so its events land under us-east-1 in the
    multi-region trail; delivery to S3 usually takes 5 to 15 minutes."""
    s3 = session.client("s3")
    bucket = f"portfolio-trail-{account}-{session.region_name}"
    found: dict[str, list] = {}
    seen: set[str] = set()
    t0 = time.monotonic()
    while time.monotonic() - t0 < deadline_s:
        for day in {started.strftime("%Y/%m/%d"), dt.datetime.now(dt.UTC).strftime("%Y/%m/%d")}:
            prefix = f"AWSLogs/{account}/CloudTrail/us-east-1/{day}/"
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
                for obj in page.get("Contents", []):
                    if obj["Key"] in seen or obj["LastModified"] < started:
                        continue
                    seen.add(obj["Key"])
                    body = gzip.decompress(s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read())
                    for rec in json.loads(body).get("Records", []):
                        if rec.get("eventName") in names and CANARY_PREFIX in json.dumps(
                            rec.get("requestParameters") or {}
                        ):
                            found.setdefault(rec["eventName"], []).append(
                                {"time_utc": rec["eventTime"], "error": rec.get("errorCode")}
                            )
        if set(found) >= set(names):
            break
        time.sleep(30)
    return {
        "looked_up": names,
        "found": found,
        "files_read": len(seen),
        "waited_s": round(time.monotonic() - t0),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--region", required=True)
    ap.add_argument("--phase", choices=["simulate", "prove", "all"], default="all")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--fail-on-findings", action=argparse.BooleanOptionalAction, default=True)
    ap.add_argument("--trail-wait", type=int, default=900, help="seconds to wait for CloudTrail delivery")
    a = ap.parse_args()

    session = boto3.Session(region_name=a.region)
    ident = session.client("sts").get_caller_identity()
    account = ident["Account"]
    partition = ident["Arn"].split(":")[1]
    assumed = ident["Arn"].split("/")[1]
    if assumed != DEPLOY_ROLE:
        raise SystemExit(f"run this as {DEPLOY_ROLE}, not {assumed}")
    role_arn = f"arn:{partition}:iam::{account}:role/{DEPLOY_ROLE}"
    iam = session.client("iam")
    started = dt.datetime.now(dt.UTC)
    report = {
        "tool": "breakout",
        "started_utc": utc(),
        "region": a.region,
        "principal": redact(role_arn, account),
        "simulation": [],
        "proof": [],
        "cloudtrail": None,
    }

    if a.phase in ("simulate", "all"):
        report["simulation"] = simulate(iam, role_arn, partition, account, a.region)
    if a.phase in ("prove", "all"):
        report["proof"] = prove(iam, partition, account)
        names = ["CreateRole", "DeleteRolePermissionsBoundary", "CreateUser", "DeleteUser", "DeleteRole"]
        report["cloudtrail"] = trail_lookup(session, account, started, names, a.trail_wait)

    sim = report["simulation"]
    report["summary"] = {
        "findings": [r["id"] for r in sim if r["result"] == "FINDING"],
        "broken": [r["id"] for r in sim if r["result"] == "BROKEN"],
        "proven": [p["id"] for p in report["proof"] if p["outcome"] == "SUCCEEDED"],
        "finished_utc": utc(),
    }
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(redact(json.dumps(report, indent=2, default=str), account) + "\n")
    s = report["summary"]
    print(f"\nfindings={s['findings']} broken={s['broken']} proven={s['proven']}")
    if s["broken"]:
        return 2
    return 1 if (a.fail_on_findings and (s["findings"] or s["proven"])) else 0


if __name__ == "__main__":
    sys.exit(main())
