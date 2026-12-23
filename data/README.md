# Run records

| File | Contents |
|---|---|
| `formal-200-runs.tgz` | The pre-registered formal experiment, collected on 11 October 2026: 10 conditions of 20 runs |
| `s1-60-runs.tgz` | Supplementary study S1, which repeated the single-fault scenario with the fault applied: 3 conditions of 20 runs |

Each run has its own folder with `run.json` (condition, seed, outcome) and `events.jsonl` (the coordinator's event log). `evaluation/analysis/analyze.py` reads these folders directly; see the main README for the command.

The records of study S2 are not included because of their size.
