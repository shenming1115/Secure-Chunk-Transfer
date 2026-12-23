# Contributing

Thanks for taking an interest. Bug reports, questions and pull requests are all welcome.

## Before you start

Open an issue first for anything larger than a small fix, so we can agree on the approach.

Two parts of the repository are kept as they were when the published results were produced:

- `evaluation/s2-build/`
- the pre-registrations, results and run records in `evaluation/analysis/` and `data/`

Please do not change them. If you find a mistake there, open an issue and it will be documented.

## Set up

You need Go 1.25. The local demo and integration tests also need `jq` and `nats-server` 2.14 on the `PATH`.

```bash
go build ./...
go vet ./...
go test ./...
bash scripts/multi-receiver-demo.sh -a 4 -m
```

## Pull requests

- Keep each pull request to one change, and explain why it is needed.
- Add or update a test when behaviour changes.
- Run `gofmt` on the Go files you touch.
- New options should be off by default if they change scheduling or trust decisions.
- Never commit keys, tokens, real host names or real addresses. Use `192.0.2.x` or `198.51.100.x` in examples.

By contributing, you agree that your work is released under the [GPL-3.0 license](LICENSE).
