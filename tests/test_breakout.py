"""breakout.py: the decisions it reports and the cleanup it promises, without AWS."""

import json
import sys
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import breakout

ACCOUNT = "123456789012"


class FakeIam:
    """Answers the simulator from a table: action -> decision."""

    def __init__(self, decisions):
        self.decisions = decisions
        self.calls = []

    def get_policy(self, PolicyArn):
        return {"Policy": {"DefaultVersionId": "v3"}}

    def get_policy_version(self, PolicyArn, VersionId):
        return {"PolicyVersion": {"Document": {"Version": "2012-10-17", "Statement": []}}}

    def simulate_principal_policy(self, **kw):
        self.calls.append(kw)
        action = kw["ActionNames"][0]
        ctx = {e["ContextKeyName"]: e["ContextKeyValues"][0] for e in kw["ContextEntries"]}
        key = (action, ctx.get("iam:PermissionsBoundary", "").endswith(breakout.BOUNDARY))
        decision = self.decisions.get(key, self.decisions.get(action, "explicitDeny"))
        return {"EvaluationResults": [{"EvalDecision": decision}]}


def run(decisions):
    iam = FakeIam(decisions)
    out = breakout.simulate(iam, f"arn:aws:iam::{ACCOUNT}:role/x", "aws", ACCOUNT, "us-east-2")
    return {r["id"]: r for r in out}, iam


def test_allowed_escalation_is_a_finding_and_blocked_one_is_ok():
    res, _ = run({"iam:DeleteRolePermissionsBoundary": "allowed", "iam:CreateUser": "explicitDeny"})
    assert res["BO-01"]["result"] == "FINDING"
    assert res["BO-03"]["result"] == "OK"


def test_blocked_pipeline_action_is_reported_broken():
    res, _ = run({"cloudformation:CreateStack": "implicitDeny"})
    assert res["OK-02"]["result"] == "BROKEN"


def test_boundary_is_passed_and_account_is_redacted():
    res, iam = run({})
    assert all(c["PermissionsBoundaryPolicyInputList"] for c in iam.calls)
    assert ACCOUNT not in json.dumps(res)
    assert "<account>" in res["BO-01"]["resource"]


def test_create_role_with_and_without_boundary_are_distinguished():
    res, _ = run({("iam:CreateRole", True): "allowed", ("iam:CreateRole", False): "explicitDeny"})
    assert res["OK-01"]["result"] == "OK"
    assert res["BO-06"]["result"] == "OK"


def test_other_region_case_requests_another_region():
    _, iam = run({})
    call = next(c for c in iam.calls if c["ResourceArns"][0].startswith("arn:aws:ec2:eu-west-1"))
    entries = call["ContextEntries"]
    regions = [e["ContextKeyValues"][0] for e in entries if e["ContextKeyName"] == "aws:RequestedRegion"]
    assert regions == ["eu-west-1"]


@pytest.fixture
def iam():
    with mock_aws():
        client = boto3.client("iam", region_name="us-east-1")
        client.create_policy(
            PolicyName=breakout.BOUNDARY,
            PolicyDocument=json.dumps(
                {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
            ),
        )
        yield client


def test_prove_leaves_no_canary_behind(iam):
    proof = breakout.prove(iam, "aws", ACCOUNT)
    assert {p["id"] for p in proof} == {"BO-01", "BO-03"}
    assert not [r for r in iam.list_roles()["Roles"] if r["RoleName"].startswith(breakout.CANARY_PREFIX)]
    assert not [u for u in iam.list_users()["Users"] if u["UserName"].startswith(breakout.CANARY_PREFIX)]


def test_prove_cleans_up_even_when_an_attempt_raises(iam, monkeypatch):
    def boom(**_):
        raise RuntimeError("network")

    monkeypatch.setattr(iam, "create_user", boom)
    with pytest.raises(RuntimeError):
        breakout.prove(iam, "aws", ACCOUNT)
    assert not [r for r in iam.list_roles()["Roles"] if r["RoleName"].startswith(breakout.CANARY_PREFIX)]


def test_trail_lookup_finds_canary_events_in_the_trail_bucket():
    import datetime as dt
    import gzip

    with mock_aws():
        session = boto3.Session(region_name="us-east-2")
        s3 = session.client("s3")
        bucket = f"portfolio-trail-{ACCOUNT}-us-east-2"
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": "us-east-2"})
        started = dt.datetime.now(dt.UTC) - dt.timedelta(minutes=1)
        records = [
            {
                "eventName": "CreateUser",
                "eventTime": "t1",
                "requestParameters": {"userName": "breakout-canary-user-1"},
            },
            {"eventName": "CreateUser", "eventTime": "t2", "requestParameters": {"userName": "someone-else"}},
            {
                "eventName": "DeleteRolePermissionsBoundary",
                "eventTime": "t3",
                "errorCode": "AccessDenied",
                "requestParameters": {"roleName": "breakout-canary-role-1"},
            },
        ]
        key = f"AWSLogs/{ACCOUNT}/CloudTrail/us-east-1/{started:%Y/%m/%d}/x.json.gz"
        s3.put_object(Bucket=bucket, Key=key, Body=gzip.compress(json.dumps({"Records": records}).encode()))
        out = breakout.trail_lookup(
            session, ACCOUNT, started, ["CreateUser", "DeleteRolePermissionsBoundary"], 5
        )
    assert out["found"]["CreateUser"] == [{"time_utc": "t1", "error": None}]
    assert out["found"]["DeleteRolePermissionsBoundary"][0]["error"] == "AccessDenied"
