<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg">
  <img src="docs/assets/hero-light.svg" alt="Secure Chunk Transfer: multi-source file transfer that checks every chunk and stops giving work to agents that cheat">
</picture>

<p align="center">
  <a href="https://github.com/shenming1115/Secure-Chunk-Transfer/actions/workflows/ci.yml"><img src="https://github.com/shenming1115/Secure-Chunk-Transfer/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <img src="https://img.shields.io/badge/Go-1.25-00ADD8?logo=go&logoColor=white" alt="Go 1.25">
  <a href="https://github.com/shenming1115/Secure-Chunk-Transfer/releases/latest"><img src="https://img.shields.io/github/v/release/shenming1115/Secure-Chunk-Transfer" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-blue" alt="GPL-3.0 license"></a>
  <a href="https://replay.shenming.my"><img src="https://img.shields.io/badge/recorded%20runs-replay.shenming.my-1a7f37" alt="Recorded runs"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#download">Download</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#results">Results</a> ·
  <a href="#repository-layout">Layout</a> ·
  <a href="#reproduce-the-evaluation">Reproduce</a> ·
  <a href="docs/README.md">Docs</a>
</p>

Fetching one file from several sources is fast, but most schedulers only look at speed. A fast agent that returns corrupted data keeps getting more work.

This project feeds the result of every chunk check back into the scheduler. Each chunk is hashed with BLAKE3 against an authenticated manifest, and the outcome decides whether that agent receives the next one. Network trouble and bad data are scored separately, so an honest agent on a poor link is not treated as an attacker.

It is the final-year capstone project of **Ch'ng Shen Ming** at Sunway University, supervised by Dr Maisarah Mansor.

## See it run

<p align="center"><img src="docs/assets/demo-attack.gif" width="860" alt="Terminal recording: agent a4 tampers with its uploads, is quarantined after two rejected chunks, and all three receivers continue"></p>

Three receivers on Debian, Ubuntu and Windows 11 get the same file over the public Internet. Agent `a4` tampers with every chunk it uploads. It is quarantined after two rejections, and the other agents finish the job.

You can step through recorded runs in the browser at **[replay.shenming.my](https://replay.shenming.my)**.

## Quick start

The local demo starts one sender, three receivers, the agents and NATS on `127.0.0.1`, then checks every output against the source. It needs Linux or WSL with Go 1.25, `jq` and [`nats-server`](https://github.com/nats-io/nats-server/releases) 2.14 on the `PATH`.

```bash
git clone https://github.com/shenming1115/Secure-Chunk-Transfer.git
cd Secure-Chunk-Transfer

bash scripts/multi-receiver-demo.sh            # normal transfer
bash scripts/multi-receiver-demo.sh -a 4 -m    # one of four agents tampers with every chunk
bash scripts/multi-receiver-demo.sh -k         # one receiver is killed mid-transfer
```

The attack run ends like this (shortened):

```text
agent summary agent=a4 state=quarantined assigned=3 completed=0 rejected=3 security_trust=0.233

RECV   STATUS     MATCH
r1     verified   YES
r2     verified   YES
r3     verified   YES
RESULT: PASS
```

On Windows, `scripts/run-capstone-demo.ps1` runs the single-receiver comparison instead. See [docs/local-capstone-demo.md](docs/local-capstone-demo.md).

## Download

Ready-made programs for Linux, Windows and macOS are on the [releases page](https://github.com/shenming1115/Secure-Chunk-Transfer/releases/latest). No Go installation is needed.

| System | Archive |
|---|---|
| Linux, Intel or AMD | `secure-chunk-transfer_<version>_linux_amd64.tar.gz` |
| Linux, ARM | `secure-chunk-transfer_<version>_linux_arm64.tar.gz` |
| Windows | `secure-chunk-transfer_<version>_windows_amd64.zip` |
| macOS, Apple silicon | `secure-chunk-transfer_<version>_darwin_arm64.tar.gz` |
| macOS, Intel | `secure-chunk-transfer_<version>_darwin_amd64.tar.gz` |

Check the download against `SHA256SUMS` with `sha256sum --ignore-missing -c SHA256SUMS`. The programs also need a running `nats-server`. The macOS builds are compiled but have not been tested. For a manual setup, see the [deployment runbook](docs/vm-deployment-runbook.md).

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
  <img src="docs/assets/architecture-light.svg" alt="Architecture diagram of the five steps below">
</picture>

1. **Signed manifest.** The coordinator records the BLAKE3 hash of every chunk and protects the manifest with an HMAC tag. The receiver knows what each correct chunk looks like before any data arrives.
2. **Task.** The coordinator scores the agents and sends the chunk to the best one.
3. **Download.** The agent fetches a byte range from the sender.
4. **Upload.** The receiver checks size, hash and metadata before it writes anything.
5. **Signed receipt.** The coordinator accepts a completion only with a matching receipt, so agents cannot claim work they did not do.

After the last chunk, the whole file is hashed again. A transfer counts as verified only when that hash matches too.

### Two trust scores

| Score | Falls when | Recovers |
|---|---|---|
| **Security Trust (S)** | wrong hash, wrong metadata, replay, invalid receipt | only through verified chunks |
| **Operational Reliability (O)** | timeout or transport error | through verified chunks |

The next agent is the one with the highest score, where `P` is recent performance, `F` spreads the work and `A` is availability:

$$\text{score} = P^{0.45} \cdot S^{0.40} \cdot O^{0.15} \cdot F^{0.10} \cdot A$$

Two security failures with a high enough suspicion score lead to a 30-second quarantine. If several agents time out together, the scheduler treats it as a shared network fault and reduces the penalty.

## Results

The evaluation ran between Singapore and a second data centre over the public Internet: a pre-registered experiment of 200 runs, then two supplementary studies of 60 and 400 runs, plus 25 descriptive runs.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/results-dark.svg">
  <img src="docs/assets/results-light.svg" alt="Bar charts. Bytes sent again: performance-only 32.8%, static round-robin 25%, Dual-Trust 1.2%. Completion time: static round-robin 18.6 s, Dual-Trust 14.9 s, greedy round-robin 13.5 s">
</picture>

| Question | Result |
|---|---|
| Was a wrong file ever accepted? | No, in any of the 685 runs |
| Is a persistent attacker isolated? | Yes, 20 of 20 runs in each verifying mode |
| Do network faults lower Security Trust? | No, 20 of 20 runs in each mode |
| Does shared-fault awareness protect honest agents? | Yes: a median of 0 deprioritised rounds against 30.5 without it |
| Is an on-off attacker caught during a shared fault? | **Not by the default rule** (0 of 20). The `repeat3` rule caught it in 20 of 20 |

**What it does not do.** The trust scores do not make transfers faster. Most of the gain over static round-robin comes from giving work to whichever agent is free, and a simple greedy scheduler was faster still. The agents always ran in the receiver's data centre, so geographically spread agents are untested. The coordinator and receivers are trusted; see [docs/security-boundaries.md](docs/security-boundaries.md).

## Repository layout

```text
cmd/                 programs: sender, receiver, agent, coordinator, transferctl and tools
internal/            scheduler, trust model, manifest, crypto, receiver ledger, console
config/              scheduler settings, ablations and experiment definitions
scripts/             local demos, experiment runners and checks
deploy/demo/         multi-host demo tool and the short command sct
deploy/ansible/      VM deployment
docs/                design notes, methods, validation reports
evaluation/
  analysis/          pre-registrations, statistics code and result tables
  orchestration/     scripts that ran the experiments on the two servers
  s2-build/          separate Go module used only for supplementary study S2
data/                run records: 200 formal runs and 60 S1 runs
```

`evaluation/s2-build` stays a separate module on purpose. It adds comparison modes, extra attacks and the `repeat3` rule to the frozen build that produced the published numbers, and mixing it into the main code would make those results harder to reproduce.

## Build and test

```bash
go build ./cmd/...
go test ./...
```

The coordinator integration tests start a real NATS server. Put `nats-server` 2.14.2 on the `PATH` or point `TRANSFER_SMOKE_NATS` at it. `internal/qos` measures real timing, so run it alone if the machine is busy.

## Run it on real hosts

`sct` drives a one-to-many transfer to Linux and Windows receivers over SSH with pinned host keys. Setup is in [deploy/demo/SCT.md](deploy/demo/SCT.md).

| Command | What it does |
|---|---|
| `sct doctor` | checks the SSH key, every receiver and free disk space |
| `sct prepare` | starts the sender and receivers and keeps them waiting |
| `sct run normal` | sends one file to every receiver |
| `sct run attack` | one agent tampers with every chunk |
| `sct run kill` | one receiver is stopped during the transfer |
| `sct hash` | recomputes every SHA-256 with the operating systems' own tools |
| `sct status` | lists recent runs and their outcomes |

## Reproduce the evaluation

```bash
cd evaluation/analysis
pip install -r requirements.txt

mkdir -p /tmp/formal && tar -xzf ../../data/formal-200-runs.tgz -C /tmp/formal
python3 analyze.py /tmp/formal -o /tmp/formal-out
```

The published tables are in [`formal-results/`](evaluation/analysis/formal-results). Hypotheses and decision rules were locked before collection, and every later change is recorded as a deviation; see [`PREREG-LOCK.md`](evaluation/analysis/PREREG-LOCK.md) and [`S2-PREREG-LOCK.md`](evaluation/analysis/S2-PREREG-LOCK.md). Raw S2 records are too large for this repository and are available on request.

## About this copy

- Server addresses and the network number are documentation values (`192.0.2.x`, `198.51.100.x`, `AS64500`), so the checksums recorded for the edited orchestration files describe the originals.
- `dev-secret` and the `CHANGE_…` passwords are public placeholders. Do not use them outside a local demo.
- Some working notes in `docs/` and `evaluation/` are in Chinese.

## Contributing

Bug reports, questions and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first, and report security problems as described in [SECURITY.md](SECURITY.md). To cite this work, use [CITATION.cff](CITATION.cff) or the "Cite this repository" button.

## License

[GPL-3.0](LICENSE). Bundled third-party code is listed in [THIRD_PARTY.md](THIRD_PARTY.md).
