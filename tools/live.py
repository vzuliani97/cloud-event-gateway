"""Live checks against a deployed stack. Run with the deploy (or admin) credentials.

  python tools/live.py smoke --stack cloud-event-gateway --out reports/smoke.json
  python tools/live.py bulk  --stack cloud-event-gateway --count 100 --out reports/bulk.json

The tool assumes the stack's producer and operator roles, signs requests with
botocore SigV4 and records expected versus observed results. It never prints
credentials, ARNs or account IDs; reports hold only sanitized results.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import json
import random
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fixtures  # noqa: E402


def outputs(stack: str, region: str) -> dict[str, str]:
    cfn = boto3.client("cloudformation", region_name=region)
    out = cfn.describe_stacks(StackName=stack)["Stacks"][0]["Outputs"]
    return {o["OutputKey"]: o["OutputValue"] for o in out}


def assume(role_arn: str, region: str) -> Credentials:
    c = boto3.client("sts", region_name=region).assume_role(
        RoleArn=role_arn, RoleSessionName=f"live-{uuid.uuid4().hex[:8]}", DurationSeconds=3600
    )["Credentials"]
    return Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])


def call(
    method: str, url: str, creds: Credentials | None, region: str, body: bytes = b""
) -> tuple[int, dict]:
    headers = {"Content-Type": "application/json"} if body else {}
    req = AWSRequest(method=method, url=url, data=body, headers=headers)
    if creds is not None:
        SigV4Auth(creds, "execute-api", region).add_auth(req)
    if not url.startswith("https://"):
        raise ValueError("only https URLs from the stack outputs are allowed")
    prepared = urllib.request.Request(  # noqa: S310 (scheme checked above)
        url, data=body or None, method=method, headers=dict(req.headers)
    )
    try:
        with urllib.request.urlopen(prepared, timeout=15) as resp:  # noqa: S310 (https URL from stack output)
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as err:
        raw = err.read()
        try:
            return err.code, json.loads(raw or b"{}")
        except json.JSONDecodeError:
            return err.code, {"raw": raw[:200].decode(errors="replace")}


def session_for(creds: Credentials, region: str) -> boto3.Session:
    return boto3.Session(
        aws_access_key_id=creds.access_key,
        aws_secret_access_key=creds.secret_key,
        aws_session_token=creds.token,
        region_name=region,
    )


def git_sha() -> str:
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()  # noqa: S603,S607
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


class Report:
    def __init__(self, kind: str) -> None:
        self.kind = kind
        self.checks: list[dict[str, Any]] = []
        self.started = dt.datetime.now(dt.UTC).isoformat()

    def check(self, control: str, name: str, expected: Any, observed: Any) -> bool:
        ok = expected == observed
        self.checks.append(
            {
                "control_id": control,
                "check": name,
                "expected": expected,
                "observed": observed,
                "status": "PASS" if ok else "FAIL",
            }
        )
        print(f"[{'PASS' if ok else 'FAIL'}] {control} {name}: expected={expected} observed={observed}")
        return ok

    def write(self, path: str, extra: dict | None = None) -> int:
        failed = sum(c["status"] == "FAIL" for c in self.checks)
        doc = {
            "kind": self.kind,
            "environment": "aws",
            "commit": git_sha(),
            "started_utc": self.started,
            "finished_utc": dt.datetime.now(dt.UTC).isoformat(),
            "checks": self.checks,
            "summary": {"passed": len(self.checks) - failed, "failed": failed},
            **(extra or {}),
        }
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps(doc, indent=2))
        return 1 if failed else 0


def wait_terminal(api: str, creds: Credentials, region: str, doc_id: str, timeout: float = 90) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        code, body = call("GET", f"{api}/documents/{doc_id}", creds, region)
        if code == 200 and body.get("status") in ("VERIFIED", "REJECTED"):
            return body
        time.sleep(1)
    return {"status": "TIMEOUT"}


def smoke(args: argparse.Namespace) -> int:
    out = outputs(args.stack, args.region)
    api, region = out["ApiUrl"], args.region
    producer = assume(out["ProducerRoleArn"], region)
    operator = assume(out["OperatorRoleArn"], region)
    r = Report("smoke")
    run = uuid.uuid4().hex[:8]
    doc = fixtures.make(f"smoke-{run}", random.Random(run))
    body = json.dumps(doc).encode()

    r.check("A-05", "unsigned POST denied", 403, call("POST", f"{api}/documents", None, region, body)[0])
    r.check(
        "A-01", "signed submit accepted", 202, call("POST", f"{api}/documents", producer, region, body)[0]
    )
    code, resp = call("POST", f"{api}/documents", producer, region, body)
    r.check("A-03", "duplicate submit is stable", (200, True), (code, resp.get("duplicate")))
    changed = {**doc, "invoice_number": "SYN-CHANGED"}
    changed["checksum_sha256"] = fixtures.document.digest(changed)
    r.check(
        "A-04",
        "same id, different content",
        409,
        call("POST", f"{api}/documents", producer, region, json.dumps(changed).encode())[0],
    )
    r.check("A-05", "malformed JSON", 400, call("POST", f"{api}/documents", producer, region, b"{bad")[0])
    r.check(
        "A-05", "oversized payload", 413, call("POST", f"{api}/documents", producer, region, b"x" * 70_000)[0]
    )
    r.check(
        "A-05",
        "operator cannot read documents",
        403,
        call("GET", f"{api}/documents/{doc['document_id']}", operator, region)[0],
    )
    from gateway import state

    owner = state.owner_id(out["ProducerRoleArn"])
    replay_url = f"{api}/ops/documents/{owner}/{doc['document_id']}/replay"
    r.check("A-05", "producer cannot replay", 403, call("POST", replay_url, producer, region)[0])

    final = wait_terminal(api, producer, region, doc["document_id"])
    r.check("A-01", "document verified end to end", "VERIFIED", final.get("status"))
    r.check("A-05", "replay of final document refused", 409, call("POST", replay_url, operator, region)[0])

    ps = session_for(producer, region)
    try:
        ps.client("sqs").send_message(QueueUrl=out["WorkQueueUrl"], MessageBody="{}")
        denied = "allowed"
    except ClientError as exc:
        denied = exc.response["Error"]["Code"]
    r.check("A-08", "producer cannot write to the queue directly", True, "AccessDenied" in denied)
    try:
        ps.client("s3").get_object(Bucket=out["BucketName"], Key="incoming/x")
        s3_denied = "allowed"
    except ClientError as exc:
        s3_denied = exc.response["Error"]["Code"]
    r.check("A-08", "producer cannot read the bucket directly", "AccessDenied", s3_denied)
    return r.write(args.out)


def pct(values: list[float], p: float) -> float:
    if not values:
        return float("nan")
    values = sorted(values)
    k = max(0, min(len(values) - 1, round(p / 100 * len(values) + 0.5) - 1))
    return round(values[k], 1)


def bulk(args: argparse.Namespace) -> int:
    out = outputs(args.stack, args.region)
    api, region = out["ApiUrl"], args.region
    producer = assume(out["ProducerRoleArn"], region)
    run = uuid.uuid4().hex[:8]
    rng = random.Random(run)
    docs = [fixtures.make(f"bulk-{run}-{i:05d}", rng) for i in range(args.count)]
    bodies = [json.dumps(d).encode() for d in docs] * 2  # every document submitted twice
    rng.shuffle(bodies)

    http_ms: list[float] = []
    codes: dict[int, int] = {}
    accepted: set[str] = set()

    def submit(body: bytes) -> None:
        t0 = time.perf_counter()
        code, _ = call("POST", f"{api}/documents", producer, region, body)
        http_ms.append((time.perf_counter() - t0) * 1000)
        codes[code] = codes.get(code, 0) + 1
        if code in (200, 202):
            accepted.add(json.loads(body)["document_id"])

    with cf.ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        list(pool.map(submit, bodies))

    # Only documents the API accepted at least once can reach a terminal state.
    waiting = [d["document_id"] for d in docs if d["document_id"] in accepted]
    with cf.ThreadPoolExecutor(max_workers=8) as pool:
        finals = list(pool.map(lambda i: wait_terminal(api, producer, region, i, timeout=120), waiting))
    statuses: dict[str, int] = {}
    e2e = []
    for f in finals:
        statuses[f.get("status", "?")] = statuses.get(f.get("status", "?"), 0) + 1
        if "finalized_at_ms" in f and "created_at_ms" in f:
            e2e.append(f["finalized_at_ms"] - f["created_at_ms"])
    r = Report("bulk")
    r.check("A-03", "documents never accepted (both attempts failed)", 0, args.count - len(accepted))
    r.check(
        "A-03", "every accepted document reached one terminal state", {"VERIFIED": len(accepted)}, statuses
    )
    r.check("A-03", "server errors", 0, sum(v for k, v in codes.items() if k >= 500))
    r.check("A-03", "accepted + duplicate responses", 2 * args.count, codes.get(202, 0) + codes.get(200, 0))
    measurements = {
        "dataset": f"{args.count} synthetic invoices, each submitted twice, shuffled",
        "concurrency": args.concurrency,
        "http_status_counts": {str(k): v for k, v in sorted(codes.items())},
        "http_acceptance_ms": {
            "p50": pct(http_ms, 50),
            "p95": pct(http_ms, 95),
            "p99": pct(http_ms, 99),
            "mean": round(statistics.mean(http_ms), 1),
        },
        "end_to_end_ms": {"p50": pct(e2e, 50), "p95": pct(e2e, 95), "p99": pct(e2e, 99), "samples": len(e2e)},
        "limitations": "Single run from one client; includes cold starts; not a capacity test.",
    }
    print(json.dumps(measurements, indent=2))
    return r.write(args.out, {"measurements": measurements})


def main() -> int:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["smoke", "bulk"])
    ap.add_argument("--stack", default="cloud-event-gateway")
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--count", type=int, default=100)
    ap.add_argument("--concurrency", type=int, default=8)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    return smoke(args) if args.command == "smoke" else bulk(args)


if __name__ == "__main__":
    sys.exit(main())
