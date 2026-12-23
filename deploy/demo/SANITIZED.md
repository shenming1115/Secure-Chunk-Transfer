# Sanitised copy

This folder is the demo tool exactly as deployed for the SPARK demo (`deploy/demo` from the worktree of commit `0d2c8ea`; every file's SHA-256 matched the copy on the controller on 6 Dec 2026), with the following literals replaced before publication:

| Original | Replaced with | Files |
|---|---|---|
| the controller's public IPv4 address | `192.0.2.10` (RFC 5737 documentation range) | README.md, hosts.example.json, test_demo.py, test_replay_site.py, check_static.py |
| a second server's public IPv4 address | `198.51.100.7` (RFC 5737) | test_replay_site.py |
| the controller's IPv4 prefix in the release scanner pattern | `192\.0\.2\.` | replay_site.py |
| the second server's IPv4 prefix in the release scanner pattern | `198\.51\.100\.` | replay_site.py |
| the operator's AS number | `AS64500` (RFC 5398 documentation ASN) | replay_site.py, check_static.py, test_replay_site.py |

The release scanner in `replay_site.py` still loads the private, uncommitted `deny-identifiers.local.json` at run time; real identifiers belong there, not in source. The offline test suite gives the same results before and after the replacement.

Excluded from the snapshot: `dist/` (built binaries), `hosts.json`, `known_hosts*`, `*.local.json`, `__pycache__/`.
