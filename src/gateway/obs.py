"""Structured JSON logs and CloudWatch Embedded Metric Format (EMF).

Logs never carry document payloads, principals or secrets. Metric dimensions
stay low-cardinality (service and outcome only, never document IDs).
"""

from __future__ import annotations

import json
import os
import sys
import time
from typing import Any

SERVICE = os.environ.get("SERVICE_NAME", "cloud-event-gateway")
NAMESPACE = os.environ.get("METRICS_NAMESPACE", "CloudEventGateway")


def log(level: str, message: str, **fields: Any) -> None:
    record = {"level": level, "message": message, "service": SERVICE, "ts": time.time()}
    record.update({k: v for k, v in fields.items() if v is not None})
    print(json.dumps(record, default=str), file=sys.stdout, flush=True)


def metric(name: str, value: float = 1, unit: str = "Count", **fields: Any) -> None:
    """Emit one EMF record. CloudWatch extracts the metric from the log line."""
    record = {
        "_aws": {
            "Timestamp": int(time.time() * 1000),
            "CloudWatchMetrics": [
                {
                    "Namespace": NAMESPACE,
                    "Dimensions": [["Service"]],
                    "Metrics": [{"Name": name, "Unit": unit}],
                }
            ],
        },
        "Service": SERVICE,
        name: value,
    }
    record.update({k: v for k, v in fields.items() if v is not None})
    print(json.dumps(record, default=str), file=sys.stdout, flush=True)
