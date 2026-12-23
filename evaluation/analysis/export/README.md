# S2 analysis input export

`s2_export.py` builds the input directory of the pre-registered S2 analysis from the DC attempt root. It runs **before** the analysis and changes nothing in it: `analyze.py`, `trustan/`, `tests/` and `hypotheses-s2.json` are untouched, and `hypotheses-s2.json` is only read.

## Why it is needed

The analysis treats every directory below its input root that holds `run.json` or `events.jsonl` as a run (`trustan/runs.py:287–299`, `discover_runs`). It reads `run.json` as written by the orchestration and never looks at `attempt-map.json`, at `orchestration.json` (`analysis_eligible`, `effective_outcome`) or at the SG batch maps. The reviewed orchestration design says so explicitly (`s2-orchestration/B-README.md:54`): "never point it at the raw attempt root. A later reviewed exporter must use selected_attempt plus VERIFIED outer status and effective outcome …".

On the raw attempt root, the analysis's own input check (`trustan/s2.py:661–711`, pre-registration §7.5) would stop it (exit 4, nothing written):
- pilots are refused;
- the superseded attempts and the 47 quarantined attempts of `fl2sg20261109T12265593927fc5`, whose raw `run.json` says PASS, would push condition counts above `expected_runs`.

The test `test_pre_registered_input_check_passes_on_export_and_stops_on_raw_root` shows both: the check passes on the export and stops on a raw root.

## Rule

For every non-pilot planned row of `attempt-map.json`, only its `selected_attempt`, and only when all of the following hold:
- `request.json` has `kind: s2` and the same `run_id` and `planned_run_id`;
- `run.json` has outcome PASS or FAIL;
- `orchestration.json` has the same `effective_outcome`, `analysis_eligible: true`, `batch_validation: VERIFIED`, and `raw_run_json_sha256` equal to the SHA-256 of `run.json`;
- the batch map has `export_permitted: true` and lists the run `VERIFIED`, analysis-eligible, with the same outcome and SHA-256;
- `run.json`, `events.jsonl`, `orchestration.json` and `request.json` exist.

In addition, every condition must have exactly `expected_runs` of these attempts. If anything fails, **nothing is written** and the problems are printed (exit 3).

Each selected attempt directory is copied unchanged, except for the payload leftovers `source.bin`, `received.bin` and `nats-data/`, which the analysis does not read. Every other attempt directory is listed in `excluded_attempts.csv` with its reason (`pilot`, `not_selected`, `sg_batch_unverifiable_sealed`). FAIL runs are exported (valid data).

The output also contains `EXPORT-MANIFEST.json` (counts per condition and outcome, batches, exclusion counts, SHA-256 of the config, the attempt map and the batch maps) and `SHA256SUMS` (every exported file).

The attempt root is never written, and an existing output directory is refused.

## Tests

```
cd analysis && python -m unittest discover -s export/tests -t . -v
```
8 tests on synthetic attempt directories. They use the analysis's own `discover_runs` and `validate_inputs`, read-only.
