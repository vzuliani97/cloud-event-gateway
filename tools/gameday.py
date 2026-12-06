"""Game day: recoverable processing failure (docs/runbooks/game-day.md), automated.

Run from an operator session (for example AWS CloudShell) in the sandbox account:

  python3 tools/gameday.py --stack cloud-event-gateway --region us-east-2 --out /tmp/gameday.json

Steps, all timestamps UTC:
  1. Enable FaultMode on the stack (affects only document IDs starting with "chaos-").
  2. Submit 10 chaos and 10 normal documents in the same minute.
  3. Wait until WorkerErrorsAlarm and ProcessingDLQAlarm are in ALARM.
  4. Disable FaultMode, then redrive the processing DLQ.
  5. Wait until every chaos document is VERIFIED; check normal documents were untouched.
Stop criteria: 30 minutes elapsed, or any non-test document affected.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import random
import sys
import time
import uuid
from pathlib import Path

import boto3

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import fixtures  # noqa: E402
from live import assume, call, outputs  # noqa: E402

from gateway import state  # noqa: E402

DEADLINE_S = 30 * 60


def utc() -> str:
    return dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def set_fault(cfn, stack: str, mode: str) -> None:
    params = cfn.describe_stacks(StackName=stack)["Stacks"][0]["Parameters"]
    new = [
        {"ParameterKey": p["ParameterKey"], "ParameterValue": mode}
        if p["ParameterKey"] == "FaultMode"
        else {"ParameterKey": p["ParameterKey"], "UsePreviousValue": True}
        for p in params
    ]
    cfn.update_stack(
        StackName=stack,
        UsePreviousTemplate=True,
        Parameters=new,
        Capabilities=["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM", "CAPABILITY_AUTO_EXPAND"],
    )
    cfn.get_waiter("stack_update_complete").wait(StackName=stack, WaiterConfig={"Delay": 10})


def alarm_names(cfn, stack: str) -> dict[str, str]:
    out = {}
    for logical in ("WorkerErrorsAlarm", "ProcessingDLQAlarm"):
        res = cfn.describe_stack_resource(StackName=stack, LogicalResourceId=logical)
        out[logical] = res["StackResourceDetail"]["PhysicalResourceId"]
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stack", default="cloud-event-gateway")
    ap.add_argument("--region", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    session = boto3.Session(region_name=args.region)
    cfn, cw, sqs = session.client("cloudformation"), session.client("cloudwatch"), session.client("sqs")
    out = outputs(args.stack, args.region)
    api = out["ApiUrl"]
    producer = assume(out["ProducerRoleArn"], args.region)
    alarms = alarm_names(cfn, args.stack)
    run = uuid.uuid4().hex[:6]
    rng = random.Random(run)
    timeline: list[dict] = []

    def mark(event: str, **extra) -> float:
        now = time.time()
        timeline.append({"t_utc": utc(), "event": event, **extra})
        print(f"{utc()} {event} {extra if extra else ''}", flush=True)
        return now

    started = mark("steady state check: alarms", states=alarm_states(cw, alarms))
    fault_start = mark("fault start: enabling FaultMode")
    set_fault(cfn, args.stack, "on")
    mark("FaultMode=on applied")

    chaos = [fixtures.make(f"chaos-{run}-{i:02d}", rng) for i in range(10)]
    normal = [fixtures.make(f"normal-{run}-{i:02d}", rng) for i in range(10)]
    batch = chaos + normal
    rng.shuffle(batch)
    codes = [
        call("POST", f"{api}/documents", producer, args.region, json.dumps(d).encode())[0] for d in batch
    ]
    mark("submitted 10 chaos + 10 normal", http_codes=sorted(set(codes)))

    detected = {}
    while len(detected) < len(alarms) and time.time() - started < DEADLINE_S:
        for logical, alarm_state in alarm_states(cw, alarms).items():
            if alarm_state == "ALARM" and logical not in detected:
                detected[logical] = time.time() - fault_start
                mark(f"{logical} -> ALARM", seconds_after_fault=round(detected[logical]))
        time.sleep(15)

    normal_states = statuses(api, producer, args.region, normal)
    mark("normal documents during fault", states=normal_states)

    mark("mitigation: disabling FaultMode")
    set_fault(cfn, args.stack, "off")
    mark("FaultMode=off applied")
    dlq_arn = sqs.get_queue_attributes(QueueUrl=out["ProcessingDLQUrl"], AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]
    dlq_depth = int(
        sqs.get_queue_attributes(
            QueueUrl=out["ProcessingDLQUrl"], AttributeNames=["ApproximateNumberOfMessages"]
        )["Attributes"]["ApproximateNumberOfMessages"]
    )
    sqs.start_message_move_task(SourceArn=dlq_arn)
    mark("DLQ redrive started", dlq_messages=dlq_depth)

    chaos_states: dict[str, int] = {}
    while time.time() - started < DEADLINE_S:
        chaos_states = statuses(api, producer, args.region, chaos)
        if chaos_states == {"VERIFIED": 10}:
            break
        time.sleep(10)
    recovered = mark("chaos documents final", states=chaos_states)

    table = session.resource("dynamodb").Table(
        cfn.describe_stack_resource(StackName=args.stack, LogicalResourceId="StateTable")[
            "StackResourceDetail"
        ]["PhysicalResourceId"]
    )
    owner = state.owner_id(out["ProducerRoleArn"])

    def record(doc_id: str) -> dict:
        item = table.get_item(Key={"pk": state.pk(owner, doc_id)}, ConsistentRead=True)["Item"]
        return {"attempts": int(item["attempts"]), "version": int(item["version"])}

    attempts = [record(d["document_id"])["attempts"] for d in chaos]
    normal_records = [record(d["document_id"]) for d in normal]
    result = {
        "hypothesis": (
            "Transient worker failures for some documents leave the rest of the batch unaffected; "
            "failing messages retry, reach the DLQ and raise alarms; after the fix a redrive completes "
            "them with no duplicate effect."
        ),
        "environment": f"aws {args.region}, personal sandbox",
        "run": run,
        "timeline": timeline,
        "detection_seconds": {k: round(v) for k, v in detected.items()},
        "recovery_seconds": round(recovered - fault_start),
        "normal_documents": normal_states,
        "chaos_documents": chaos_states,
        "chaos_attempts": attempts,
        "normal_attempts": sorted({r["attempts"] for r in normal_records}),
        "dlq_messages_redriven": dlq_depth,
        "limitations": "One run. Detection time includes CloudWatch metric and alarm evaluation delay.",
    }
    passed = (
        normal_states == {"VERIFIED": 10}
        and chaos_states == {"VERIFIED": 10}
        and set(detected) == set(alarms)
        and all(r["attempts"] == 1 for r in normal_records)
    )
    result["status"] = "PASS" if passed else "FAIL"
    Path(args.out).write_text(json.dumps(result, indent=2))
    print(json.dumps({k: result[k] for k in ("status", "detection_seconds", "recovery_seconds")}, indent=2))
    return 0 if passed else 1


def alarm_states(cw, alarms: dict[str, str]) -> dict[str, str]:
    resp = cw.describe_alarms(AlarmNames=list(alarms.values()))
    by_name = {a["AlarmName"]: a["StateValue"] for a in resp["MetricAlarms"]}
    return {logical: by_name.get(name, "?") for logical, name in alarms.items()}


def statuses(api, creds, region, docs) -> dict[str, int]:
    counts: dict[str, int] = {}
    for d in docs:
        _, body = call("GET", f"{api}/documents/{d['document_id']}", creds, region)
        counts[body.get("status", "?")] = counts.get(body.get("status", "?"), 0) + 1
    return counts


if __name__ == "__main__":
    sys.exit(main())
