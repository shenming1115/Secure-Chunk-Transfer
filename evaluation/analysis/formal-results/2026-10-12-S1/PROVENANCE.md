# Supplementary study S1 results, 2026-10-12

D9 rerun of C05-C07 with the fault applied (code-v5 scheduled-Coordinator timing). Output of the locked S1 configuration; nothing edited by hand.

| Item | Value |
|---|---|
| Pre-registration | S1 section locked 2026-10-12 09:07 MYT, before the first S1 run |
| Plan | s1-plan.csv 4a2916e057099b7df49208b65379c6b91ddd490a3b9c64953d80b3122eae69fa (60 rows) |
| Orchestration | code-v5, B-SHA256SUMS 1a10038ddeb5b8e33beb7c557e6e998dd1d68fb70605abd57f3876235f283411 |
| SG batch | fl2sg20261012T005533e46fdeea, batch-end 9f222708b0191d645db7b529f25608c0034576439513d10db487cfb23e8144b1; reconciled VERIFIED, export_permitted True (s1-runs and s1-pilot-runs) |
| Analysis code | analysis/pipeline commit 76aedd6, config analysis/hypotheses-s1.json (f0541d40...), unmodified |
| Input | s1-analysis.tgz 8a85a1fa75ff71b2fca2901d33dee88f11948125804847003c8c40ba337f479b (run.json, events.jsonl, checkpoint.json, orchestration.json, request.json per run) |
| Exposure | s1-exposure.txt 68cc8b7514b17e1d9d445617bcd13f32dee7279f8b899bc45ed39738fa1fa2e4: 60/60 exposed (2 timeouts each) |
| Runs | 60 valid (60 PASS), 0 INCOMPLETE, 0 retries |
