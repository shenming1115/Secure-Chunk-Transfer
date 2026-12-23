param()
$ErrorActionPreference='Stop'
$lf=[char]10
$base=$PSScriptRoot
$workspace=Split-Path -Parent $base
$members=@('common.py','fixture64.py','sg_batch.py','profile.TBD.json','A-README.md','A-CROSSWALK.md','check-A.ps1')
$checks=[Collections.Generic.List[object]]::new()
function Check([string]$name,[bool]$ok,[string]$evidence) {
    $checks.Add([pscustomobject]@{name=$name;status=$(if($ok){'PASS_STATIC_ONLY'}else{'FAIL'});evidence=$evidence})
    if(-not $ok){throw ('Static source review failed: '+$name)}
}
function ReadText([string]$name){[IO.File]::ReadAllText((Join-Path $base $name),[Text.Encoding]::UTF8)}
function Has([string]$text,[string]$part){$text.Contains($part)}
foreach($name in $members){
    $path=Join-Path $base $name
    Check ('member-'+$name) (Test-Path -LiteralPath $path -PathType Leaf) 'Exact new delivery member.'
    $bytes=[IO.File]::ReadAllBytes($path)
    $text=ReadText $name
    Check ('encoding-'+$name) ($bytes.Length -gt 0 -and $bytes[0] -ne 239 -and -not $text.Contains([char]13) -and -not $text.Contains([char]0)) 'UTF8 without BOM, LF, no NUL.'
}
$common=ReadText 'common.py';$sg=ReadText 'sg_batch.py';$fixture=ReadText 'fixture64.py'
$srcRoot=Join-Path $workspace 'stage0-linux-build-lf/source'
$server=[IO.File]::ReadAllText((Join-Path $srcRoot 'internal/sender/server.go'))
$sender=[IO.File]::ReadAllText((Join-Path $srcRoot 'cmd/sender/main.go'))
Check 'frozen-health-api' ((Has $server 'HandleFunc("GET /health"') -and (Has $server 'w.Write([]byte("ok\n"))')) 'internal/sender/server.go:151,164-166; no hash endpoint assumed.'
Check 'frozen-public-chunk-api' ((Has $server 'q.Get("offset")') -and (Has $server 'q.Get("size")') -and (Has $server 'strconv.FormatInt(size, 10)')) 'server.go:174-195,250-262; query range and exact byte length.'
Check 'frozen-sender-cli' ((Has $sender 'flag.String("listen", ":9000"') -and (Has $sender 'sender.NewServerWithOptions(*filePath')) 'cmd/sender/main.go:28-29,188-189; legacy public serving.'
Check 'frozen-commit' (Has $common '91402b2fd4d28f0fe480865b88e45e5e48c1c963') 'No Go/source changes.'
Check 'analysis-commit' (Has $common 'fee5de2dca522346d4492f210ff82720889b1fc8') 'Exact consumer contract pinned.'
Check 'fixture-size-and-public-recipe' ((Has $common '67108864, 262144') -and (Has $common '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f') -and (Has $fixture 'range(64)') -and (Has $fixture '"-aes-256-ctr"') -and (Has $fixture '"-nosalt"')) 'D3 public64MiB same1MiB key/IV; no secret.'
Check 'three-explicit-samples' (Has $fixture '(0, FIXTURE_BYTES // 2, FIXTURE_BYTES - CHUNK_BYTES)') 'First/middle/last256KiB bytes and sourceSHA.'
Check 'fixture-bounded-worker' ((Has $fixture '"--worker-unit", unit') -and (Has $fixture 'verify_resources(root, saved') -and (Has $fixture '"RuntimeMaxSec="')) 'OpenSSL inside typed resource-verified transient unit.'
Check 'argv-no-shell' ((Has $common 'shell=False') -and -not ([regex]::IsMatch($common+$sg+$fixture,'shell\s*=\s*True|subprocess.*\["ssh"|\beval\('))) 'List argv; no SSH/shell interpolation.'
$failureKeys=@('failure_1_utc','failure_2_location','failure_3_command_redacted','failure_4_exit')
Check 'four-field-failure' (@($failureKeys | Where-Object {-not $common.Contains($_)}).Count -eq 0) 'UTC/location/redacted operation/exit+STOP.'
Check 'evidence-preserved-private' ((Has $common 'mode=0o700') -and (Has $common '0o600') -and (Has $common 'os.fsync') -and -not ($sg.Contains('rmtree('))) 'Unique private evidence; no deletion.'
Check 'mandatory-tbd' ((Has $common '"TBD/invalid required value: "') -and (Has $sg 'load_profile(args.profile')) 'No production resource defaults.'
$profile=(ReadText 'profile.TBD.json') | ConvertFrom-Json
Check 'null-approval' ($null -eq $profile.approved_for -and $null -eq $profile.review_receipt) 'Template intentionally unrunnable.'
Check 'null-budgets' ($null -eq $profile.pilot_budget_seconds -and $null -eq $profile.formal_budget_seconds) 'No historical120 or invented pilot budget.'
foreach($role in $profile.resources.PSObject.Properties){
    Check ('null-profile-'+$role.Name) (@($role.Value.PSObject.Properties | Where-Object {$null -ne $_.Value}).Count -eq 0) 'All resources explicitlyTBD.'
}
Check 'manual-lifetime-4h' (Has $sg '0 < args.lifetime_seconds <= 14400') 'Explicit1..14400; no auto-renew.'
Check 'guard-death-independent' ((Has $sg '"BindsTo=" + cfg["guard_unit"]') -and (Has $sg '"After=" + cfg["guard_unit"]') -and (Has $sg '"RemainAfterExit=no"') -and (Has $sg '"ExecStopPost="')) 'Dependent live guard and stoppost; no active-exited guard.'
Check 'bird-readonly' ((Has $sg '["birdc", "show", "protocols", "upstream_v6"]') -and (Has $sg 'row == baseline_row') -and -not ([regex]::IsMatch($sg,'\["birdc", "(configure|restart|disable|enable)"'))) 'Whole state/session-since row; show only.'
Check 'guard-compact-full-anomaly' ((Has $sg 'guard-metrics.jsonl') -and (Has $sg 'guard-anomaly.json') -and (Has $sg '"full_snapshot": sample') -and (Has $sg '"last_readonly_outputs": _LAST_READONLY_OUTPUTS') -and (Has $sg '"psi_avg10"')) 'Healthy summary plus CPU/OOM/monotonic metrics; anomaly full snapshot and last outputs.'
Check 'readonly-raw-byte-hash' ((Has $sg 'hashlib.sha256(result.stdout).hexdigest()') -and (Has $sg 'hashlib.sha256(result.stderr).hexdigest()') -and (Has $sg '"raw-bytes-hex"')) 'Hash original output bytes, strict UTF8 parser; timeout bytes retained.'
Check 'ufw-canonical-tokens' ((Has $sg '"from", DC, "to", SG, "port", "9000", "proto", "tcp"') -and (Has $sg '["ufw", "--force", "delete"] + r["rule"], timeout') -and -not (Has $sg '["ufw", "--force", "delete"] + r["rule"] + ["comment"')) 'Reviewer-verified canonical order and deletion without comment; restore validation retained.'
Check 'ufw-raw-added-evidence' ((Has $sg 'ufw-show-added-before.json') -and (Has $sg 'ufw-show-added-after.json')) 'Pilot will preserve actual show-added raw output; no execution now.'
Check 'reviewer-fixture-receipt' ((Has (ReadText 'A-README.md') 'REVIEWER_REPORTED_LINUX_TEST') -and (Has (ReadText 'A-README.md') '4926336c9b04cfb2123acf02fff6d5f3156896b19c2f031ee63ed3627d26f92b')) 'Expected64MiB SHA is reviewer report, not this checker runtime verification.'
Check 'guard-clock-gap' ((Has $sg '"guard sample gap"') -and (Has $sg '"clock step; uncertain interval"')) 'Gap/step not healthy.'
Check 'kernel-parse-and-throttle' ((Has $common '"nr_throttled", "throttled_usec"') -and (Has $common 'memory.events') -and (Has $common 'host_oom_kill') -and (Has $common 'avg10') -and (Has $common 'throttle_delta')) 'CPU/OOM/PSI/MemAvailable parsed; no missing-zero.'
Check 'sender-separate-counters' ((Has $sg 'sender-counters-start.json') -and (Has $sg 'sender-counters-end.json') -and (Has $sg 'sender-throttle-delta.json')) 'Separate Sender unit counters; own cap only.'
Check 'typed-resource-verification' ((Has $common 'out.strip() == "t " + str(expected)') -and (Has $common 'resource["cpu_percent"] * 10000')) 'Bus uint64, percent to usec/sec.'
Check 'owned-identity-stop' ((Has $common 'assert_identity(root, saved') -and (Has $common 'proc_start_ticks') -and (Has $common 'invocation_id') -and -not ($sg.Contains('killall') -or $sg.Contains('pkill'))) 'No name/PID-only sweep.'
Check 'exact-ufw-ownership' ((Has $sg 'ufw_source_restriction_reviewed') -and (Has $sg 'before == cfg["ufw_reviewed_rules_sha256"]') -and (Has $sg 'sha("/etc/ufw/user.rules") == r["after_sha"]') -and (Has $sg '["ufw", "--force", "delete"] + r["rule"]')) 'Manual review+hash+uniquecomment; changedrules retained.'
Check 'sg-only-bind-source' ((Has $common 'SG, DC = "198.51.100.7", "192.0.2.10"') -and (Has $sg '"from", DC, "to", SG, "port", "9000"')) 'No public NATS/Receiver/unrelated networking.'
Check 'begin-end-receipts' ((Has $sg 'batch-start.json') -and (Has $sg 'batch-end.json') -and (Has $sg 'guard_log_sha256') -and (Has $sg 'guard_early_death_or_missing_final_log')) 'Only batch start/end human handoff; absentlogs UNKNOWN.'
$manual=$sg.Substring($sg.IndexOf('def stop(args):'))
$guardEnd=$sg.Substring($sg.IndexOf('    finally:'))
Check 'graceful-stop-counter-order' ((Has $sg 'raise StopBatch("manual_stop", normal=True)') -and $manual.IndexOf('write_json(root / "stop-requested.json"') -lt $manual.IndexOf('while time.monotonic() < deadline:') -and $manual.IndexOf('while time.monotonic() < deadline:') -lt $manual.IndexOf('stop_owned(root, saved') -and $guardEnd.IndexOf('sender-counters-end.json') -lt $guardEnd.IndexOf('stop_owned(root, saved')) 'Request then bounded wait; guard captures end counters before own Sender stop; identity-verified hard fallback.'
$parserTokens=$null;$parserErrors=$null
[void][Management.Automation.Language.Parser]::ParseFile($PSCommandPath,[ref]$parserTokens,[ref]$parserErrors)
Check 'powershell-checker-syntax' ($parserErrors.Count -eq 0) 'OnlyPS parser, no Python/Bash.'
$manifest=@($members|ForEach-Object{(Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $base $_)).Hash.ToLowerInvariant()+'  '+$_})
[IO.File]::WriteAllText((Join-Path $base 'A-SHA256SUMS'),($manifest -join $lf)+$lf,[Text.UTF8Encoding]::new($false))
$report=[pscustomobject]@{overall='STATIC_SOURCE_CHECKS_PASS_RUNTIME_UNEXECUTED';utc=[DateTime]::UtcNow.ToString('o');scope='A_SG_FIXTURE_ONLY';checks=$checks.ToArray();check_count=$checks.Count;member_count=$members.Count;design_sha256=(Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $workspace 'formal-linux-stage1-design.md')).Hash.ToLowerInvariant();python_syntax='NOT_EXECUTED';bash_python_systemd_vm='NOT_EXECUTED';server_baseline='UNKNOWN';runtime_authorized=$false;manifest_sha256=(Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $base 'A-SHA256SUMS')).Hash.ToLowerInvariant()}
[IO.File]::WriteAllText((Join-Path $base 'A-static-review.json'),($report|ConvertTo-Json -Depth 12)+$lf,[Text.UTF8Encoding]::new($false))
Write-Output ('A_STATIC_ONLY_PASS checks='+$checks.Count+' members='+$members.Count)

