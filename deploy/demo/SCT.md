# sct: short commands for the multi-host demo

`sct.py` is a thin front end for `demo.py`. It adds no transfer behaviour of its own: every transfer, check and clean-up is still done by `demo.py`, with the same hosts file, pinned known_hosts and evidence rules.

## Install (on the controller, e.g. the Linux DC)

Build the Linux and Windows binaries first. This needs Go 1.25 and a clone of the repository, and writes `deploy/demo/dist/`:

```bash
go mod download
bash deploy/demo/build.sh
```

Then install the command:

```bash
install -m 755 deploy/demo/sct.py /usr/local/bin/sct
sct init        # finds demo.py, hosts.json, known_hosts, the public key and nats-server, then writes ~/.config/sct/sct.conf
sct doctor      # every line must show ✓ and the last line must say "ready"
```

`sct init` asks for each value with the detected default in brackets; press Enter to keep it. Paths that do not exist are rejected immediately. The config is a plain `KEY=VALUE` file (mode 0600) that holds paths only, never secrets.

| Key | Meaning |
|---|---|
| `DEMO_DIR` | folder that contains demo.py |
| `HOSTS` | hosts.json (the Receivers) |
| `KNOWN_HOSTS` | pinned known_hosts file |
| `IDENTITY_PUBLIC` | public half of the SSH key used for the Receivers |
| `DIST` | folder with the built binaries (default `DEMO_DIR/dist`) |
| `NATS_SERVER` | nats-server executable |
| `SOURCE` | file to send (empty = demo.py's public test file) |
| `KILL_AFTER_CHUNKS` | chunks before r3 is stopped in `sct run kill` (default 4) |
| `MTU_SERVICE` | optional systemd unit checked by `sct doctor` (empty = skip) |

## Commands

| Command | What it does |
|---|---|
| `sct doctor` | Checks the SSH agent, every Receiver (via `demo.py check`), free disk and the optional MTU service |
| `sct prepare [file]` | `demo.py --present scenario prepare`: starts the Sender and all Receivers and keeps them waiting |
| `sct run normal` | Sends one file to every Receiver (prepares first if nothing is prepared) |
| `sct run attack` | Agent a4 tampers with every chunk it uploads (`scenario malicious`) |
| `sct run kill` | r3 is stopped mid-transfer (`scenario kill-r3 --after-chunks KILL_AFTER_CHUNKS`) |
| `sct hash [run-id]` | Recomputes the SHA-256 of the source and of each Receiver's output **without demo.py** (`sha256sum` on Linux, `Get-FileHash` on Windows, over the same pinned SSH) |
| `sct status` | The last runs and whether each matched its expected outcome |
| `sct discard` | `demo.py scenario discard` |
| `sct config` | Shows the config in use |
| `sct clean-shell` | Opens a shell with a plain `$` prompt, for screen recording |

Config lookup order: `$SCT_CONFIG`, `./sct.conf`, `~/.config/sct/sct.conf`, `/etc/sct.conf`.

## Note on the kill scenario

`--after-chunks` is a trigger point, not where the Receiver actually stops: stopping a Windows Receiver over SSH takes a few seconds, and more chunks arrive in the meantime. With the 128 MiB test file, a trigger of 48 stopped r3 only after all 128 chunks had arrived (the lane still failed closed, at finalisation). A trigger of 4 stopped it at 52/128. Check `fault_effective` in the receipt and the r3 progress bar.
