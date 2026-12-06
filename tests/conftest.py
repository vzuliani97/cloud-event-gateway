from __future__ import annotations

import base64
import json
import random
import sys
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools"))

from gateway import api, worker  # noqa: E402
import fixtures  # noqa: E402

ACCOUNT = "123456789012"
PRODUCER = f"arn:aws:iam::{ACCOUNT}:role/ceg-producer"
PRODUCER_B = f"arn:aws:iam::{ACCOUNT}:role/ceg-producer-b"
OPERATOR = f"arn:aws:iam::{ACCOUNT}:role/ceg-operator"
OUTSIDER = f"arn:aws:iam::{ACCOUNT}:role/someone-else"


def session_arn(role_arn: str, session: str = "s1") -> str:
    name = role_arn.rsplit("/", 1)[1]
    return f"arn:aws:sts::{ACCOUNT}:assumed-role/{name}/{session}"


@pytest.fixture
def aws(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    with mock_aws():
        kms = boto3.client("kms").create_key()["KeyMetadata"]["Arn"]
        boto3.client("s3").create_bucket(Bucket="ceg-docs")
        q = boto3.client("sqs").create_queue(QueueName="ceg-work")["QueueUrl"]
        boto3.client("dynamodb").create_table(
            TableName="ceg-state",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        for k, v in {
            "TABLE_NAME": "ceg-state",
            "BUCKET_NAME": "ceg-docs",
            "KMS_KEY_ARN": kms,
            "QUEUE_URL": q,
            "PRODUCER_PRINCIPALS": f"{PRODUCER},{PRODUCER_B}",
            "OPERATOR_PRINCIPALS": OPERATOR,
        }.items():
            monkeypatch.setenv(k, v)
        for mod in (api, worker):
            for fn in ("_s3", "_sqs", "_store"):
                if hasattr(mod, fn):
                    getattr(mod, fn).cache_clear()
        yield {"queue_url": q}


def http(route: str, principal: str | None, body=None, path=None, b64=False) -> dict:
    event = {"routeKey": route, "requestContext": {}, "pathParameters": path or {}}
    if principal:
        event["requestContext"]["authorizer"] = {"iam": {"userArn": principal}}
    if body is not None:
        raw = body if isinstance(body, str) else json.dumps(body)
        if b64:
            event["body"], event["isBase64Encoded"] = base64.b64encode(raw.encode()).decode(), True
        else:
            event["body"] = raw
    return event


def submit(doc, principal=None) -> dict:
    resp = api.handler(http("POST /documents", principal or session_arn(PRODUCER), doc))
    resp["json"] = json.loads(resp["body"])
    return resp


def s3_message(key: str, bucket: str = "ceg-docs") -> str:
    return json.dumps(
        {
            "source": "aws.s3",
            "detail-type": "Object Created",
            "detail": {"bucket": {"name": bucket}, "object": {"key": key}},
        }
    )


def sqs_event(*bodies: str) -> dict:
    return {"Records": [{"messageId": f"m{i}", "body": b} for i, b in enumerate(bodies)]}


@pytest.fixture
def make_doc():
    rng = random.Random(7)
    return lambda doc_id="inv-1": fixtures.make(doc_id, rng)
