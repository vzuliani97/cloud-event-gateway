# Runbook: DLQ alarm

Alarms: `ProcessingDLQAlarm` (worker failed 3 times), `DeliveryDLQAlarm` (EventBridge could not deliver).

1. Do not redrive yet. Find the cause first.
2. Look at the worker logs for the last 30 minutes:
   ```
   aws logs filter-log-events --log-group-name <WorkerLogs> --filter-pattern '{ $.level = "WARN" || $.level = "ERROR" }'
   ```
   `error_type` tells infrastructure faults (throttling, KMS) from contract problems (`malformed message`).
3. Peek without deleting: `aws sqs receive-message --queue-url <ProcessingDLQUrl> --visibility-timeout 0`.
4. Fix the cause (deploy the fix, or turn `FaultMode` off after a game day).
5. Redrive: `aws sqs start-message-move-task --source-arn <ProcessingDLQ ARN>` (back to the source queue).
   For a single document: `POST /ops/documents/{owner_id}/{document_id}/replay` with the operator role.
6. Confirm: DLQ empty, queue age back under 120 s, affected documents VERIFIED or REJECTED in the status API.
7. Record the timeline in `evidence/` (UTC timestamps, counts, cause, fix).

Replays are idempotent: terminal documents are refused (409) and duplicates have no effect.
