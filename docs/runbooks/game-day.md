# Game day: recoverable processing failure

Hypothesis: when the worker fails transiently for some documents, healthy documents in the same batch still
finish, the failing ones retry and then land in the DLQ, an alarm fires, and after the fix an operator replay
completes them without duplicate effects.

Steady state: queue age < 120 s, DLQ empty, every test document reaches VERIFIED.
Stop criteria: any non-test document affected, unexpected cost alert, or 30 minutes elapsed.

1. Baseline: `tools/live.py bulk --count 20` and record the results.
2. Fault start (UTC): redeploy with `FaultMode=on` (affects only IDs starting with `chaos-`).
3. Submit 10 `chaos-` documents and 10 normal ones in the same minute.
4. Observe: normal ones VERIFIED; chaos ones RETRYABLE_FAILURE, then DLQ after 3 receives; `WorkerErrorsAlarm`
   and `ProcessingDLQAlarm` in ALARM. Record detection time (fault start → alarm state change).
5. Mitigate: redeploy with `FaultMode=off`, then follow `dlq.md` step 5.
6. Recovery time = fault start → all chaos documents VERIFIED. Check `attempts`, `replay_count`, no extra
   effects (`version` of normal documents unchanged).
7. Write the record in `evidence/game-day-<date>.md`: timeline, counts, what surprised you, follow-ups.

One run is one data point, not an average.
