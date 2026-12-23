# Formal results, 2026-10-11

Output of the pre-registered pipeline on the formal 200-run collection. Nothing in this directory was edited by hand.

| Item | Value |
|---|---|
| System under test | stage0-frozen 91402b2fd4d28f0fe480865b88e45e5e48c1c963 |
| Pre-registration | locked 2026-10-11 (see ../../PREREG-LOCK.md); post-lock deviations D7 (harness, during collection) and D8 (reconciliation, after collection) |
| Plan | plan.csv a9b8b82006c7cf06d6f6ce3673c633130c3ef004990bd5efd0e3d20001522c7f (200 rows) |
| Analysis code | branch analysis/pipeline, commit b312498557867bdf2f8dd7e6669b79b87158748e, unmodified |
| Input | C3 read-only analysis view; EXPORT-SHA256SUMS b313ba3c3b84f40e21dd7ee5fc1ffb6facade7403fdf4b57c19d244554a7395b (copied here, verified before analysis); transfer archive analysis-view-v1.tgz f6ea9e34b393cd40ab3895441521ed8eea50ba759da138f21b9ab78a81e18c1a |
| Command | `python3 analysis/analyze.py <analysis-view-v1> -o <out>` with the default hypotheses.json |
| Runs | 200 valid (193 PASS, 7 FAIL), 0 INCOMPLETE; 204 attempts, 4 harness INCOMPLETE retried once each |

The raw run evidence (556 MB) is kept on the DC host and is not committed.
