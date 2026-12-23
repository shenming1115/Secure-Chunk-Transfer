# Evaluation

| Folder | Contents |
|---|---|
| [`analysis/`](analysis) | Pre-registration records, `hypotheses*.json`, the statistics pipeline (`trustan/`), its tests and the published result tables (`formal-results/`) |
| [`orchestration/`](orchestration) | The scripts that started, guarded and reconciled runs on the two servers |
| [`s2-build/`](s2-build) | The Go module used for supplementary study S2. It adds the `repeat3` rule, round-robin and CP1 comparison modes, and extra attacks to the frozen build. Every addition is off by default |

## Tests

```bash
cd evaluation/analysis
pip install -r requirements.txt
python3 -m unittest discover -s tests -t .
python3 -m unittest discover -s supplement/tests -t .
python3 -m unittest discover -s descriptive/tests -t .
```

Run the three sets separately, because the second checks that no third-party module is loaded. One test in the first set, `test_delivered_config_refuses_until_the_lock_appendix_is_filled`, describes the state before the S2 pre-registration was locked. It fails now that the locked values are filled in, and CI skips it.
