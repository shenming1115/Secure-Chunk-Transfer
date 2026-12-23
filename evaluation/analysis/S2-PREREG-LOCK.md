# S2 预登记锁定记录

> 状态：**已锁定**。锁定时刻为本文件所在 git 提交的提交时间（由 Shen Ming 提交，即为确认）。按预登记 v0.3.1 第 13 节逐项列出；第 1–12 项锁定后不再改写，后续信息只追加在第 13 项。正式实验的 `PREREG-LOCK.md` 不改。

## 1. 预登记最终版
- 文件：`analysis/S2-PREREG-DRAFT-v0.3.1.md`（v0.3.1，审查者 2026-11-05 审查通过、同意锁定；文件名保留交审时的名字，内容逐字节不变）
- SHA-256：`c4d4ea0c539a59b58483e27e2d7dcc6978db9b628d90817f13777902b8c8e901`
- 锁定后的任何改动都按正式的冻结后规则记为新的偏差。

## 2. 被测系统（SUT）
- 分支 `feature/s2-cp1-completion`，提交 **`48e12c3911568b7b80271d6cde9f72dd71ba7b86`**（基于 `91402b2` / `stage0-frozen`，S2 改动全部默认关闭）。
- 构建：`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -trimpath`，`go1.26.4`，工作区干净；重新构建一次，四个二进制逐字节相同（可复现）。

| 文件 | SHA-256 |
|---|---|
| `bin/sender` | `f62f19abda5d59ae2d19d56a607c22a3f7cb8ccf0deff974b5f7470d1807b8d6` |
| `bin/agent` | `a92407ab500b775b5874303c4e7757dfc160d1dfe92a9c16840d6e2428ec7b06` |
| `bin/coordinator` | `84a24f191bfb150d4b057c4af62e100eb039a196ad099f51ec8b6d84a127c87f` |
| `bin/receiver` | `5117a3a73b86060c31576d68e4aa73e6b7817f695d1ea849dc8552b834b7dc4a` |
| `build-info.txt` | `f76d34f2ec9ee8a8b106c4d8f1e1d5bec7d09145f6d02c3c217b8d8a8ee30efd` |

- 这些值同时写在 pilot profile 的 `s2_sut` 中，编排程序在每次运行前核对。
- 锁定用提交上的 Go 测试日志（F2）：定向 4 个包、`-race` 2 个包、`go vet ./...`、全量 31 个包，全部通过（审查 zip `s2-review-bundle-v0.3.1.zip`，`0639996f…`）。
- 在 DC 上实际安装的二进制 SHA-256（`install-dc.sh` 打印，2026-11-05）：sender `f62f19ab…`、agent `a92407ab…`、coordinator `84a24f19…`、receiver `5117a3a7…`、build-info `f76d34f2…`，**和上表一致**。安装目录 `/root/capstone-demo/s2/`。
- 在 SG 上实际安装的 `sender` SHA-256（`install-sg.sh` 打印，2026-11-05）：`f62f19ab…`、build-info `f76d34f2…`，**和上表一致**。安装目录 `/root/capstone-s2/`。

## 3. 编排程序
- 本地 git 仓库 `s2-orchestration`（第一个提交是原样的 code-v5 `7ee82df`），提交 **`4f05fcb526f015513b3db5bbc8d91940b7d358c3`**。
- `S2-SHA256SUMS` 的 SHA-256：`91846961b6c752dc406959d0491fcc9269fd89d026ea1817c85f669baf5d3226`
- 离线检查 `s2_check.py`：613 项全部通过（日志在 v0.3.1 审查 zip 中）。
- `pilots.csv`：62 个 pilot，SHA-256 `10a27a40518d47e1a511d557c01f4861bdea201484847b2d6413c1efc994e209`（审查者已独立重新生成比对）。
- 部署包（`common.py` 中的地址已替换为占位符，在服务器上由 `restore-common.py` 还原并核对 `S2-SHA256SUMS`）：

| 包 | SHA-256 |
|---|---|
| `s2-dc-48e12c3.zip` | `bfd993d0718f3bccd91b2e52f3ebb19a1ee907a73e70d414baed43dac979b469` |
| `s2-sg-48e12c3.zip` | `ca0a32ab13d614e0062c02551f4ada5274ca96892f0bbb25f0b51d2a4ffee5c9` |

- DC 上 `restore-common.py` 的输出：`RESTORE_OK common.py 2dfb252c4687bbc3f2399d83d004a808a7497f58e0d469fa7adc42bd3aecf268`；随后 `sha256sum -c S2-SHA256SUMS` → `DELIVERY_OK`。地址从 DC 上正式目录的 `common.py` 读出（只读，不打印）。
- SG 上 `restore-common.py` 的输出：`RESTORE_OK common.py 2dfb252c…`（和 DC 相同）；`DELIVERY_OK`。地址从 SG 上正式目录的 `common.py` 读出。
- NATS：DC 上安装的是官方 v2.14.2 原始下载（`/root/nats-download/…`，SHA-256 `10349df4…`，和正式实验批准的二进制相同），复制到 `/root/capstone-demo/s2/nats/`。

## 4. plan.csv
- 425 行，SHA-256 **`4b2773e78d4d03fd8e70dfda40de89714bd6ab2dc803fa243ffb3c0116c0f34d`**（审查者已独立重新生成比对）。
- 行数 = 第 4.6 节的总量（约 487）减去 pilot（62）。

## 5. 锁定附录 `S2-LOCKED-PARAMETERS.json`
- 锁定时为 `status: "TBD"`，SHA-256 `7003dd6ccc71c28950cf948609b240c6286d1bc01815793e90799f73a7302a74`（`4f05fcb`）。所有值为 null，plan 中的行在 `status` 变为 `locked` 之前一律拒绝运行。
- pilot 之后的两次填写（HET 速率、各类预算）各自提交审查，提交号和附录的最终 SHA-256 作为本记录的附加条目追加在第 13 节，不改写本节。
- 分析配置 `hypotheses-s2.json`（`f5163ff`，SHA-256 `1a017ee51488211105dd97e7239aebb70ef0c7b07f3e90d88742f7195144b94f`）中的 `s2_locked_parameters` 届时复制同样的值。

## 6. fixture
key `00 01 … 1f`（公开），AES-256-CTR，无 salt，输入为全零。预先固定的值来自 `s2_support.FIXTURES`（锁定前在本机用 openssl 独立核对过四个值）。

| fixture | 大小 | IV | 预先固定的 SHA-256 | DC 实测 | SG 实测 |
|---|---|---|---|---|---|
| `64mib-v2`（= 正式 fixture） | 64 MiB | `00 01 … 0f` | `4926336c9b04cfb2123acf02fff6d5f3156896b19c2f031ee63ed3627d26f92b` | MATCH | MATCH |
| `64mib-v1`（STC/STB 上一版） | 64 MiB | `01 02 … 10` | `d029168693c1c3feb2c48a36e0082ffb2ba0891d2459ffb1b40dea32ea1c52a1` | MATCH | MATCH |
| `256mib` | 256 MiB | `00 01 … 0f` | `e564bb9e36a24b6f2d44b817e5bade7ea603e62197fa0dfef5f8f0830d78477b` | MATCH | MATCH |
| `1gib` | 1 GiB | `00 01 … 0f` | `369d49c2faf9dcb2b9ae2d80fd87ac56c42cc37704b70cbf90522d3d99c972f1` | MATCH | MATCH |

- DC 核对结果文件 `fixtures-DC.txt`（2026-11-05T06:57:56Z）SHA-256 `a352f1ceb38f7199d866bbb47d03dd0ba15ca1b3dce1fa7edeace623f572b24c`；OpenSSL 3.5.7；`ALL_FIXTURES_MATCH`。
- SG 核对结果文件 `fixtures-SG.txt`（2026-11-05T07:00:43Z）SHA-256 `2715dbab278203196c88c4df56fd3d33a68f83bcdb60da11e861a7de70cafc60`；OpenSSL 3.0.13；`ALL_FIXTURES_MATCH`。
- 核对方式：流式计算，不在盘上留下 fixture（1 GiB fixture 到规模扫描真正要跑时才由 `fixture64.py` 生成，生成时它再核对一次同样的值）。

## 7. TEMP 所用 S1 时间表（从 code-v5 原样复制）
- `S1_COORDINATOR_DELAY_MS = 5000`：Coordinator 在锚点 + 5.0 s 定时启动；
- `S1_FAULT_OFFSET_MS = 4000`：故障窗口在 Coordinator 定时启动后 4.0 s（锚点 + 9.0 s）打开；
- 窗口时长 `2500 + 200·(seed % 3)` ms；受影响的 agent 为 `temporary-agent`；
- 来源：code-v5 `dc_support.py`（`code-v5-copy.tgz` SHA-256 `3a1dbd63…`，`B-SHA256SUMS` `1a10038d…`）。

## 8. 分析代码
- 分支 `s2/analysis`，提交 **`f5163ffa0b2a1ccce827ca860d578e5d7aeed7c4`**，`hypotheses-s2.json` 见第 5 项。
- 分析测试 165 个全部通过。
- 回归核对：用两套冒烟数据（stage0、stage5 格式）跑正式分析，`f5163ff` 和 `e62e44a` 的 **24 个输出文件（含图）逐字节相同**（日志在 v0.3.1 审查 zip 中）。
- 正式判定函数的 None 核对：H1、H2a、H3a、S1-H2a 共 260 次运行没有 None；只有 H1 负对照有 7 次（应为 0/20 而非 0/13，最终报告更正）。
- 分析提交号的关系（审查 H3）：锁定提交本身和之后的两次附录填写都会在 `s2/analysis` 上产生 `f5163ff` 之后的新提交。这些提交只增改文档（本文件、预登记）和 `hypotheses-s2.json` 的 `s2_locked_parameters`，分析代码（`trustan/`、`analyze.py`、`tests/`）保持 `f5163ff` 的状态。pilot profile 记录 `f5163ff`（pilot 期间只记录，不和仓库 HEAD 比对）；正式运行的 `s2_frozen` profile 固定第二次填写之后的提交。分析时用 `git diff f5163ff <该提交> -- analysis/trustan analysis/analyze.py analysis/tests` 核对代码没有变化（应为空）。

## 9. DC 和 SG 的系统状态（`collect-system-state.sh` 输出，只读）
| 项 | DC | SG |
|---|---|---|
| 系统状态文件 SHA-256 | `b99b8cf1d440162edd7cb9b1d690520b9d8b54ab1ee00e6a8da85c5880dfb22b`（06:58:01Z） | `d5d2729779869d8b53aea47fa8ebfffaa45866d2f9fe8e82f3fdbf6df621b185`（07:00:54Z） |
| OS（`/etc/os-release`） | Debian 13.7 (trixie) | Ubuntu 24.04.4 LTS |
| 内核 | 6.12.111+deb13-cloud-amd64 | 6.8.0-136-generic |
| CPU（型号、核数、AVX2、SHA-NI） | QEMU Virtual CPU（KVM），2 核；AES-NI 有，AVX2 无，SHA-NI 无 | Intel Broadwell（Hyper-V），1 核；AES-NI 有，AVX2 有，SHA-NI 无 |
| 内存 | 3.83 GiB，可用 3.44 GiB，无 swap | 0.93 GiB，可用 0.57 GiB；swap 2.34 GiB |
| 磁盘剩余（相关分区） | `/` 9.17 GB（8.54 GiB） | `/` 13.93 GB（12.97 GiB） |
| Python / openssl 版本 | 3.13.5 / 3.5.7 | 3.12.3 / 3.0.13 |
| Go 版本（如已安装；SUT 是在工作站上构建的） | 未安装 | 未安装 |
| NATS（`nats-server -v`、SHA-256 应为 `10349df4…`） | v2.14.2，`10349df4…` | — |
| 时间同步（chrony / timesyncd、偏差） | systemd-timesyncd，已同步；stratum-1 服务器，RootDelay 0，RootDispersion 1.007 ms，jitter 0.5 ms | systemd-timesyncd，已同步；stratum-2 服务器，RootDelay 9.689 ms，RootDispersion 25.512 ms，jitter 4.0 ms |
| ufw 状态、`/etc/ufw/user.rules` SHA-256 | active，默认拒绝入站；`837422b4c9dcf356323711c24c71273c0e40bcd109c7fd7c0b1ebd0f87e935b6`；没有 9000/tcp 规则 | active，默认拒绝入站；`2460118e7b79dbd30a6d4ed418c0ded36fb29263eefce6f81c2fe058d90e7ad2`；没有 9000/tcp 规则 |
| BIRD（`birdc show status` / `show protocols`，只读） | — | BIRD 2.14，自 2026-09-13 起运行，未重新配置；上游 BGP 会话 Established（since 2026-09-13），安装和核对前后不变 |
| 残留的 `fl2*` unit、4222/9000/9001 端口 | unit 无；端口无监听 | 端口无监听；有一个正式实验留下的 `fl2fixture…service`（`FORMAL_REVIEW:fixture:SG`，active/exited，`RemainAfterExit=yes`，没有进程、没有监听）。它不影响 S2（S2 的 unit 名带随机 uuid，只检查同名冲突），属于正式实验的状态，按规则不动 |

- 时钟不确定度（审查者决定）：两台机器都用 systemd-timesyncd，没有 chrony，所以没有 Last offset 读数。按 RootDispersion + RootDelay/2 + jitter 估算，较大的 SG 约 35 ms。这个值也是 guard 判断"时钟跳变"的阈值，所以取 **max(估算值, 正式 profile 的 0.25 s) = 0.25 s**，和正式实验相同。
- 时钟证据 `clock-bound-v1` 和 pilot profile 在锁定之后生成（手册第 3 步），SHA-256 追加到第 13 项。
- pilot profile 的 `resources`、`guard`、`timeouts` 原样复制 `/root/capstone-formal/profile.formal.v1.json`（`formal_frozen`，正式锁定记录中的 SHA-256 `326ef2db…`）。审查者核对过：G07 的 8 个 agent 满载也是 8 × 256 MiB = 2 GiB，在 slice 的 3 GiB 上限内（DC 内存 3.83 GiB）。如果 pilot 因资源或 guard 判 INCOMPLETE，改 profile 并审查后开新批次重试，记为偏差。DC 和 SG 使用同一个 profile 文件。

## 10. benchmark（描述性证据，不属于 S2 运行）
- `cmd/s2-hashbench`，测法 v2（`105de11`）。stream-receiver 测法下 BLAKE3 / SHA-256：DC 4.6–4.9 倍（无 AVX2、无 SHA-NI），SG 6.0–6.5 倍（AVX2、无 SHA-NI）。报告 SHA-256：DC `42634edb…`，SG `2266e114…`；v1 初步结果 DC `fca2d819…`、`4359fc88…`。

## 11. 锁定时间和声明
- 锁定时间：本文件所在 git 提交的提交时间（Shen Ming 提交）。
- 声明：锁定时不存在任何 S2 正式数据，也没有跑过任何 S2 pilot。锁定前在 DC 本机拓扑上做过的 1 GiB 单接收端诊断测试（D、E 两组）和 BLAKE3/SHA-256 benchmark 都不是 S2 数据，不进入任何分析（S2-D10、S2-D18）。

## 12. 审查经过
- 预登记 v0.1 → v0.2 → v0.2.1 → v0.2.2 → v0.3（锁定前审查 A1–A14、B1–B15）→ v0.3.1（F1–F5、G1–G9），审查者 2026-11-05 同意锁定。
- 审查 zip：`s2-review-bundle.zip`（`961561f0…`）、`s2-review-bundle-v0.3.zip`（`4f29247d…`）、`s2-review-bundle-v0.3.1.zip`（`0639996f…`）。
- HET 兜底的决定：在 2 s lease 下取满足约束的最慢一档，如实记录实际倍数，报告写明"约 1.7–1.8 倍而非原定 4 倍"及原因（S2-D19）。

## 13. 锁定后的附加条目（只追加，不改写上文）
- （待追加）HET 标定提案 SHA-256、审查结论、附录第一次填写的提交号和附录 SHA-256。
- （待追加）预算提案 SHA-256、审查结论、附录 `status: locked` 的提交号和附录 SHA-256；`hypotheses-s2.json` 对应提交号。
- （待追加）stc-check / stb-check 的 Linux 核对结果（预登记 §9 第 4 条的处理规则）。

### 13.1 锁定后 SG 主机的环境变化（2026-11-06，与实验无关的服务）
- 变化由 Shen Ming 本人操作，时间线（UTC）：
  - 第一个批次之前：开启 IPv6 转发；加入 networkd drop-in `10-netplan-enp1s0.network.d/90-accept-ra.conf`（`IPv6AcceptRA=yes`）；建立 WireGuard `wg0`（UDP 51820，只转发家用服务器的一个 IPv6 /52）；安装 sing-box（VLESS+Reality，TCP 443，00:25:16 启动，00:31:22 重启）；ufw 新增 51820/udp、443/tcp 和 2 条转发规则，转发默认策略改为 deny。`/etc/ufw/user.rules` 从锁定时的 `2460118e…` 变为 `3d9191e9…`，之后所有批次都以 `3d9191e9…` 为审阅过的基线。
  - 批次 `fl2sg20261106T0038018d189321` 期间：sing-box 重启（00:54:34、01:25:48），sshd reload（01:16:14、01:19:52，AllowUsers 临时修改后恢复）。所有批次期间 ufw 都没有改动；每个批次收尾时都核对过，防火墙恢复到基线。
  - Tailscale 在更早之前已安装（路由表 52 只含 100.x 地址），这次没有改动。
- 决定（Shen Ming）：之后的 S2 批次 sing-box 和 wg0 照常运行，不停用，改为测量并披露。从第二个 B1 批次起，每个 SG 批次开始和结束时各做一次只读快照，内容是 enp1s0、wg0 的收发字节，以及 sing-box 的 CPUUsageNSec、MemoryCurrent。快照文件为 SG 上的 `/root/capstone-s2/lock/snap-<批次>-start.txt` 和 `-end.txt`。B1 期间 wg0 每个批次的收发都在 1 MB 以内，sing-box 只用来做 SSH。
- 证据：SG 的 `/root/changes-2026-11-06.txt`、`/root/sg-baseline-20261106T012632Z.log`。新的 SG 系统状态：2026-11-06T01:44:14Z `803a23ba…`，2026-11-07T02:28Z `bdd2c9ab…`。
- 结论：排查后确认，这些变化不是 13.2 那两次 INCOMPLETE 的原因（见 13.2）。

### 13.2 两次 INCOMPLETE：DC 服务商的路径 MTU 黑洞
- `S2-PILOT-het-calibration-K04-rate655360-r1` 在 2026-11-06T00:41:51Z 判 INCOMPLETE（批次 `fl2sg20261106T0038018d189321`），`-retry1` 在 01:47:18Z 判 INCOMPLETE（批次 `fl2sg20261106T014416375f0608`）。两次都是 `harness_failure:timed out`，发生在 DC 启动阶段的 SG 探测：`/health` 成功，但 256 KiB 的 fixture 样本 30 s 内没有收到。当时 Coordinator 还没启动，没有任何传输。
- 原因（2026-11-07 查明）：DC 发往任何公网地址的满长包（1500 字节）都被丢弃，而且不回 ICMP，形成路径 MTU 黑洞。DC 的路径 MTU 在 1438 到 1447 字节之间。SG 发往公网的 1500 字节包正常；SG 和 DC 之间两个方向都是 1428 能过、1480 不能过。2026-11-04 的 demo 经同一路径传输 1 GiB 还是正常的，所以这是 DC 服务商在 11-04 之后的变化。排除过的因素：
  - S2 Sender 本身：在 DC 回环地址上测试，`/health` 和三段 256 KiB 样本都是 0.00 s 返回，SHA 一致；
  - SG 防火墙：没有针对 DC 的 UFW BLOCK 记录，9000 规则确实放行了 DC 的 SYN；
  - sing-box：只处理 443，没有 nat 或 mangle 规则；
  - Tailscale：路由表 52 只含 100.x；
  - wg0：只承载 IPv6。
- 审查者在 2026-11-06 一度把它判为"原因未确定的一次性连通失败"，retry1 的审查同意记录就是这样写的。retry1 以同样方式失败后，这个判断已撤回。
- 修正（锁定后偏差）：2026-11-07T02:28:14Z 起，DC 上给去 SG 的路由设为 `mtu lock 1400 advmss 1360`。只改 DC，SG 不动；这个设置不持久，可以用 `ip route del` 撤销。S1 正式实验的 TCP MSS 是 1460，S2 此后是 1360，同样的数据量包数约多 7%。之后的全部 S2 pilot 和全部 S2 正式运行都在这个设置下进行。修正后，每个批次在启动驱动之前，都按编排程序的方式（health 加三段样本核对 SHA）探测三轮，全部通过。

### 13.3 STB 的编排程序 bug
- `S2-PILOT-stb-check-K10-r1` 在 2026-11-07T02:40:33Z 判 INCOMPLETE（批次 `fl2sg20261107T022858a3b540a0`）。原因：S2 新增的角色名 `prepare_stale` 生成的 unit 名，在 `systemd-run` 之前就被 `common.unit_show` 的命名检查拒绝（这个检查不允许下划线）。unit 并没有被创建，收尾程序按规则暂停，validation 为 `TERMINAL_INCOMPLETE_DC_CLEANUP_FAILED`。
- 修正（锁定后偏差）：`s2-orchestration` 提交 `0e5f2994db69f59ef1b98b3b2536821869e7f713`。
  - 角色名改为 `preparestale`；新增不依赖 systemd 的 unit 名检查，它在修正前正好对 K10、X19、X20 和 pilot 52 失败，修正后全部通过；
  - `S2-SHA256SUMS` 由 `91846961…` 变为 `99c4346c…`；`common.py` 没有改动，仍是 `2dfb252c…`；
  - 审查通过，2026-11-07 部署到 DC 和 SG，两边都 `DELIVERY_OK`，旧文件备份在各自的 `orch-backup-4f05fcb/`。
  - 这个角色只在 STB 场景中启动，所以不影响已经跑完的 HET 标定和 STC。
- 修正后的 `S2-PILOT-stb-check-K10-r1-retry1` 为 PASS（批次 `fl2sg20261107T033126fa460507`）。

### 13.4 B1 的批次和结果
| SG 批次 | 时间（UTC） | 运行 | batch-map SHA-256 |
|---|---|---|---|
| `fl2sg20261106T0038018d189321` | 11-06 00:38–01:41 | het-calibration 655360 r1：INCOMPLETE | `7afaf9b3…` |
| `fl2sg20261106T014416375f0608` | 11-06 01:44–05:44（到期自动收尾） | 同上 retry1：INCOMPLETE | `5634ba31…` |
| `fl2sg20261107T022858a3b540a0` | 11-07 02:28–02:54 | retry2 PASS；另外 7 个 het-calibration PASS；stc-check PASS；stb-check INCOMPLETE | `83da6c32…` |
| `fl2sg20261107T033126fa460507` | 11-07 03:31–04:05 | stb-check retry1 PASS；10 个 het-calibration PASS | `6547e829…` |

- 四个批次都核对为 `VERIFIED`、`export_permitted True`，ufw 都恢复到基线，BIRD 会话都没有变化。
- 合计：het-calibration 18 个全部 PASS（9 档 × 2 次），stc-check PASS，stb-check PASS（retry1）。3 次 INCOMPLETE 不算数据。
- 使用的文件：时钟证据 `clock-bound-s2.json`（`b385ad20…`，不确定度 0.25 s，有效期 2026-11-05T09:00Z 到 11-19T09:00Z）；pilot profile `8105ff2c…`。fixture：DC 的 64mib-v2 和 64mib-v1、SG 的 64mib-v2，都由 `fixture64.py` 生成，与预先固定的值一致。
- 残留：DC 上有 3 个 `failed` 的 executor unit，对应 3 次 INCOMPLETE，没有进程；DC 和 SG 上有 fixture unit，状态为 active/exited。这些都不影响运行，S2 全部结束后存档清理。

### 13.5 预登记 §9 第 4 条的 Linux 核对（2026-11-07）
- STB（`S2-PILOT-stb-check-K10-r1-retry1`）：上一版 manifest 的 `file_version` 是字符串 `'0'`，当前版是 `'1'`；两版都有 `session_id`，而且不同。注入日志 `fault-attack-agent.jsonl` 里有 `stale_bundle` 4 次。
- STC（`S2-PILOT-stc-check-K09-r1`）：注入日志里有 `stale_content` 3 次。
- S2 构建的 agent 有 `-slow` 参数。
- 结论：§9 第 4 条的情形都没有出现，STC、STB 和 X31 按预登记运行。

### 13.6 HET 速率提案（审查结论）
- `het-rate-proposal.json` SHA-256 `1bf5e3c6afb42dd2f05e6542edf615a358c7787caa78d20a5288756eb1579e65`。9 档都没有 FAIL。
  - 合格的 6 档：2097152、1572864、1048576、786432、720896、655360 B/s。它们的 p95 都小于 1 s，lease 超时都是 0。
  - 不合格的 3 档：524288（p95 1.014 s）、393216（1.379 s）、262144（1.997 s）。
- 规则是在合格档中取慢/正常 duration_ms 中位数之比最接近 4 的一档。结果为 **1048576 B/s**：比值 5.37，p95 0.573 s，超时 0。`het_executable: true`。
- 审查者 2026-11-07 核对：规则执行正确（其余合格档的比值分别为 1.05、1.11、13.6、17.4、21.3，都比 5.37 离 4 更远）。同意采用 1048576 B/s。
- 与第 12 项的预期不同：锁定前估计只能达到约 1.7–1.8 倍，S2-D19 的兜底是取满足约束的最慢一档。实际上在约束内达到了 5.37 倍，兜底没有触发，报告按实际值写。
- 附录第一次填写的提交号和附录 SHA-256：（待追加）。
- 附录第一次填写：`s2-orchestration` `1149e950fb75c1abe7ea442454be8916cf140afe`（`S2-LOCKED-PARAMETERS.json` `bac1d0a1…`，`S2-SHA256SUMS` `ab3299ac…`）；`s2-analysis` `6b5ebf2265e382cc03b19e565bf66beed069d0eb`（`hypotheses-s2.json` 只改 `het_executable` 和速率）。2026-11-07 部署到 DC 和 SG，`DELIVERY_OK`。
- 填写后，分析测试 `test_delivered_config_refuses_until_the_lock_appendix_is_filled` 预期失败：它断言交付时速率仍为 null。这个测试没有改，因为第 8 项要求分析代码（含 `tests/`）保持 `f5163ff` 的状态；换回 null 配置时 165/165 通过。

### 13.7 第二个编排程序 bug，以及用真实二进制核对参数
- `S2-PILOT-het-static-K05-r1` 在 2026-11-07T04:36:23Z 判 INCOMPLETE（批次 `fl2sg20261107T043331cda298e2`）。prepare 报 `round-robin modes require -round-robin-agents`：Coordinator 在 `-prepare-only` 时也校验模式参数，而 prepare 的 argv 只带了 `-mode`。
- 修正时另外发现：`s2_support.agents` 对所有攻击场景都生成 STC/STB 的上一版 fixture 参数，而 launcher 在其他场景传入的 `stale_dir` 是 None，所以元数据篡改、重放、伪造完成的全部行会在启动任何进程之前抛 `TypeError`。受影响的是 K11、K12（确认性）和 X21–X30，plan 中共 70 行，没有 pilot 受影响。
- 修正（锁定后偏差）：`s2-orchestration` `4da47ce6b062a444fc2b977b663ba4faac1a977f`。
  - prepare 带上和正式运行相同的 `-round-robin-agents`；STC/STB 的参数只在这两个场景生成；
  - 新增 `s2_argv_check.py`：在工作站上用 `48e12c3` 的真实二进制和 nats-server v2.14.2，把每个条件和 pilot 的每个角色的 argv 都实际跑一遍。修正前 19 行失败，修正后 104 个可运行的行全部通过（948 个角色核对，0 失败）；
  - 118 行中 99 行的 Coordinator 两条 argv 和 agent 参数，修正前后逐字节相同，已跑完的 pilot 都在其中；
  - manifest 和 `-mode` 无关：5 种模式 prepare 同一文件，不同的只有随机的 session、nonce 及由它们派生的签名，和同一模式 prepare 两次的差异相同；
  - `S2-SHA256SUMS` 由 `ab3299ac…` 变为 `d8f4f026…`。审查通过，2026-11-08 部署到 DC 和 SG，`DELIVERY_OK`。
- 修正后的 `S2-PILOT-het-static-K05-r1-retry1` 为 PASS。

### 13.8 B2–B4 的批次和结果
| SG 批次 | 时间（UTC） | 编排程序 | 运行 | batch-map SHA-256 |
|---|---|---|---|---|
| `fl2sg20261107T043331cda298e2` | 11-07 04:33–05:26 | `1149e95` | het 3 个 PASS（速率 1048576，附录 `bac1d0a1…`）；het-static r1 INCOMPLETE | `7c8a4c3c…` |
| `fl2sg20261107T052655709ee532` | 11-07 05:26–09:26（到期自动收尾） | `1149e95` | temp-s1、slow3、g03–g07 共 21 个 PASS | `c7ad814d…` |
| `fl2sg20261108T032045c7b6e2d6` | 11-08 03:20–03:53 | `4da47ce` | het-static r1-retry1、r2、r3 共 3 个 PASS | `b5f2b0b5…` |
| `fl2sg20261108T035335179e8e1c` | 11-08 03:53–07:53（到期自动收尾） | `4da47ce` | 没有运行（见下） | — |
| `fl2sg20261109T022533cbd607f4` | 11-09 02:25–02:41 | `4da47ce` | g01 3 个 PASS（256 MiB） | `454c9907…` |
| `fl2sg20261109T024144315dd209` | 11-09 02:41–03:16 | `4da47ce` | g02 3 个 PASS（1 GiB，每个约 8 分钟） | `8951c68a…` |

- 第二个批次的 21 个运行用的是 `1149e95`。`s2_argv_check.py` 证实这些类别在修正前的代码上就能正常运行，修正也不改变它们的 argv。
- `fl2sg20261108T035335179e8e1c`：开好后操作员没有及时在 DC 上启动驱动，批次到期自动收尾，没有任何运行。`sg_reconcile` 以 "no own run requests for this batch" 拒绝为它生成 batch map（exit 20）。它的 `batch-end.json`（`39e10594…`）、guard 记录和防火墙回滚记录都已核对 SHA，保存在 DC 的 `sg-return/b3-g01/`。
- 两次批次快照不完整：`fl2sg20261107T052655709ee532` 的结束快照是到期约 18 小时后才补做的；`fl2sg20261108T035335179e8e1c` 的结束快照是到期约 18.5 小时后补做的。其余批次的快照都在开始和结束时当场做。
- fixture：256 MiB（`e564bb9e…`）和 1 GiB（`369d49c2…`）都在 DC 和 SG 上用 `fixture64.py` 生成，与预先固定的值一致。SG 生成 1 GiB 用时 32 s，生成前后 BIRD 会话不变。
- 所有批次的防火墙都恢复到基线 `3d9191e9…`，BIRD 会话都没有变化。DC 去 SG 的路由在每个批次开始前都核对过带 `mtu lock 1400`。
- pilot 合计：可运行的 53 个全部 PASS（netem 的 9 个没有实现，不运行）。中途 4 次 INCOMPLETE 都已查明原因、修正，并经审查后重试：2 次是 DC 的 MTU 黑洞（13.2），1 次是 STB 角色名（13.3），1 次是 het-static 的 round-robin prepare（13.7）。INCOMPLETE 不算数据。

### 13.9 预算提案（审查结论）和附录第二次填写
| 类别 | pilot 完成时间（s） | 预算（s） | 提案 SHA-256 |
|---|---|---|---|
| g01 | 33.57、33.60、34.70 | 110 | `45115de6…` |
| g02 | 383.37、381.11、387.50 | 1170 | `b02e0daf…` |
| g03 | 28.20、27.33、27.81 | 90 | `03d8372c…` |
| g04 | 3.69、4.78、4.85 | 20 | `4f2cc0a6…` |
| g05 | 7.01、5.06、3.56 | 30 | `595cd9f2…` |
| g06 | 7.89、9.15、7.95 | 30 | `b2078cd1…` |
| g07 | 5.04、4.91、4.83 | 20 | `f812ed4b…` |
| het（het 加 het-static） | 15.35、15.31、15.36、19.30、19.04、18.07 | 60 | `415ec8cb…` |
| slow3 | 15.50、15.88、15.70 | 50 | `e4cfbc15…` |
| temp-s1 | 15.35、15.26、15.37 | 50 | `3d0981ba…` |

- 公式是 `ceil(max(completion)×3/10)×10`；centre 保持正式实验的 60 s。审查者在 2026-11-09 逐类核对公式和样本，同意全部采用。
- 观察到的现象（不影响预算，分析时留意）：g04、g05、g07 的完成时间（4–7 s）短于 64 MiB 中心条件类 pilot（约 15 s），g06（2 个 agent）约 8–9 s。
- 附录第二次填写（`status: locked`）：`S2-LOCKED-PARAMETERS.json` `093af03a…`，`S2-SHA256SUMS` `84d50a689ed81928754fb348ee14bfe8c714e37c3eff3542208a31e1c72007b8`；`hypotheses-s2.json` 只改 `budgets_seconds`。
  - `s2_check.py` 643 项全部通过；`s2_argv_check.py` 在 locked 附录下 104 行全部通过；分析测试 164/165，唯一的失败是 13.6 所述的预期失败。`plan.csv` 和 `pilots.csv` 逐字节不变。
  - 两个提交号和部署结果：（待追加）。

### 13.10 正式运行的准备
- 手册 `RUNBOOK-formal.md`（第 1 版）。照 `plan.csv` 的顺序分为 A（1–235，64 MiB）、B（236–240，256 MiB）、C（241–245，1 GiB）、D（246–400，64 MiB）；netem 和 CP1 拓扑的 25 行没有实现，不运行。估计运行时间 9.4–14.8 h，分 6–7 个 SG 批次。
- 正式 profile 由 `make-frozen-profile.py` 从 pilot profile 生成：资源、guard、timeouts、时钟、SUT 原样复制，`approved_for: s2_frozen`，`s2_analysis_commit` 为第二次填写的分析提交号。SHA-256：（待追加）。
- 时钟证据 `b385ad20…` 有效到 2026-11-19T09:00Z；如需更新，在两个批次之间更换，并记为偏差。

### 13.11 13.9、13.10 中待追加的内容
- 附录第二次填写的提交：`s2-orchestration` `23af648`（`S2-LOCKED-PARAMETERS.json` `093af03a…`，`S2-SHA256SUMS` `84d50a68…`）；`s2/analysis` `d0e167e3d09acdb4058e274f29061630274fa4cf`（`hypotheses-s2.json` 的 `budgets_seconds`）。随后 `c87cc59` 只追加本文件 13.7–13.10。
- 部署：DC 和 SG 的 `orch/` 都核对为 `S2-SHA256SUMS` `84d50a68…`，`DELIVERY_OK locked 1048576`。
- 正式 profile `profile.s2.formal.json`：SHA-256 `92d66c3a217f13595d7a7debf947052e72d049ae628cbdb41bafa352bd7c387b`，`approved_for: s2_frozen`，`s2_analysis_commit` `d0e167e…`；时钟证据仍为 `b385ad20…`（整个正式运行都在有效期内）。

### 13.12 正式运行：批次总表
正式运行从 2026-11-09T03:58:46Z 开始，最后一行在 2026-11-09T15:02:35Z 完成，最后一次 reconcile 在 2026-11-09T23:15Z 左右。全部使用 fixture 和 profile 的锁定值；DC 去 SG 的路由在每个批次开始前都核对过带 `mtu lock 1400 advmss 1360`。

| 批次 | batch_id | 内容 | batch-start | batch-end | return tar | batch map | 结果 |
|---|---|---|---|---|---|---|---|
| s2f-a1 | `fl2sg20261109T0357132ff8820e` | A：rows 1–198 | `8ffafa06…` | `93106d16…` | `c69099e0…` | `36a6d5fb…` | 197 PASS；row 198 INCOMPLETE（13.13）；export_permitted True |
| s2f-a2 | `fl2sg20261109T080124f51f3899` | row 198 retry1，rows 199–235 | `ddbbe8e7…` | `94f63aae…` | `d90dc668…` | `e26daf56…` | 38 PASS；True |
| s2f-b1 | `fl2sg20261109T0848459f0c4102` | B：rows 236–240（256 MiB） | `1ef5d991…` | `39b823d4…` | `4c40b03d…` | `b26d3d72…` | 5 PASS；True |
| s2f-c1 | `fl2sg20261109T0909368d4204ea` | C：rows 241–245（1 GiB） | `d317073c…` | `2851819d…` | `c4bb7085…` | `46f9279d…` | 5 PASS；True |
| s2f-d1 | `fl2sg20261109T100739a9c328e1` | D：rows 246–332 | `facb09a7…` | `588d4726…` | `65f62e6c…` | `5a09586a…` | 85 PASS，1 FAIL（row 306，13.14）；row 332 INCOMPLETE（13.13）；True |
| s2f-d2 | `fl2sg20261109T12265593927fc5` | row 332 retry1，rows 333–379 | `b44d8fa1…` | `4b8d486d…` | `c02ee2a8…` | `306d8d61…` → `d6334b69…` | 整批隔离（13.15）；False |
| s2f-d3 | `fl2sg20261109T14150671bc9017` | rows 332–379 重跑（332 为 retry2，其余 retry1），rows 380–400 | `41d9597d…` | `1e14ddb8…` | `a406b7f4…` | `16dd753a…` | 67 PASS，2 FAIL（13.14）；0 INCOMPLETE；True |

- 编排程序：s2f-a1 到 s2f-d2 用 `23af648`；s2f-d3 用 `95aa18c`（13.15、13.13 的修正）。profile、plan、fixture、SUT 二进制全程不变。
- 完成后 `attempt-map.json` 共 453 行（400 行正式 + 53 个 pilot），每一行都有选中的 attempt。
- 每个批次 SG 的 `user.rules` 在结束时都恢复到开批时的基线（s2f-d2 除外，见 13.16），BIRD `vultr_v6` 一直是 Established，session since 2026-09-13 不变。
- SG 背景负载（手工快照，`snap-<批次>-{start,end}.txt`）：各批次 enp1s0 的发送量与"运行次数 × fixture 大小"加协议开销一致；wg0 每个批次不到 1 MB；sing-box 每个批次的 CPU 增量在 0.1–4 s（s2f-d3 的结束快照在批次到期约 1 h 后才记录，包含空闲时间），NRestarts 始终为 0。s2f-d3 起快照加入 `wg-de2`。

### 13.13 NATS 4222 端口的进程信息竞争（3 次，偏差）
- rows 198（`S2-K01-shared-network-fault-with-malicious-control-dual-trust-adaptive-repeat3-full-r19`）、332（`S2-X19-stale-bundle-dual-trust-adaptive-full-r2`）、379（`S2-X16-shared-network-fault-with-malicious-control-cp1-additive-full-r5`）判 INCOMPLETE，原因都是 `harness_failure:foreign/nonloopback listener`。NATS 刚启动时，`ss -H -lntp '( sport = :4222 )'` 输出 `LISTEN 0 4096 127.0.0.1:4222 0.0.0.0:*`，没有 `users:((…pid=…))`；`dc_single.py` 的 `port_ready`（`23af648` 第 495–496 行）要求有 `pid=`，于是拒绝。对照：同样的检查在 row 197 的输出带 `users:(("nats-server",pid=…,fd=4))`。当时 DC 没有其他监听，也没有残留的 fl2 单元。
- 推断原因：`ss -p` 先读进程表、后列套接字，在两者之间打开的套接字就不带进程信息。这是 harness 的问题，与被测系统和结果无关，判为 INCOMPLETE 是正确的。
- 处理：row 198 和 row 332 经审查后各以 `--retry-approval` 重试一次，均 PASS（row 198 retry1 在 s2f-a2；row 332 retry1 在 s2f-d2，后被整批隔离，最终使用 s2f-d3 的 retry2）。row 379 的原始 attempt 随 s2f-d2 一起映射，在 s2f-d3 重跑。
- 修正（与 13.15 同一次审查、同一个提交 `95aa18c`）：恰好一行、本地地址正好是 `127.0.0.1:<port>`、没有 `users:(…)` 时，视为"还没准备好"，在原有闸门时限内继续轮询；多行、非回环地址、pid 不一致仍然直接拒绝，超时后仍判失败。`s2_check.py` 有不依赖 systemd 的测试，旧代码在两种"没有 users"的情况上失败。s2f-d3 的 69 次运行没有再出现 INCOMPLETE。
- 驱动的停批标记：`batch-stop-fl2sg20261109T0357132ff8820e.json`（row 198）、`batch-stop-fl2sg20261109T100739a9c328e1.json`（row 332）、`batch-stop-fl2sg20261109T12265593927fc5.json`（row 379）。

### 13.14 FAIL（有效数据，不重跑）
- 3 次 FAIL，都是 `X03`（持续恶意 agent，performance-only 调度）：row 306 `S2-X03-persistent-malicious-performance-only-full-r3`（s2f-d1），以及 s2f-d3 中的 `S2-X03-persistent-malicious-performance-only-full-r5` 和 `-r2` 的重跑 attempt。
- 三次的 `failure_reason` 都是 `coordinator_exit_1`；`coordinator.log` 显示 performance-only 不隔离恶意 agent（例如 row 306：evil-agent 被拒 87 次，`quarantined=false`），某一块用完 8 次尝试，完成 255/256，`FINAL_VERIFY_FAILED`、`final_hash_verified=false`，Coordinator 拒绝交付。fail-closed：没有接受错误数据。

### 13.15 批次 s2f-d2 的整批隔离和重跑规则（偏差）
- s2f-d2（12:26–13:22Z）包含 row 332 retry1 和 rows 333–378（47 次，原始结果全部 PASS）以及 row 379（INCOMPLETE，13.13）。结束时 `sg_batch.py finalize` 在 `ufw_rollback` 处中断（`UFW rules changed; own load stopped, exact rule retained for manual review`），原因见 13.16。封存的 `batch-end.json`（`4b8d486d…`）只记录了异常，缺少 guard 和 Sender 日志的 SHA-256，`analysis_health` 为 `UNKNOWN`，也没有 `ufw-rollback.json` 和 `bird-end.json`；guard 文件本身在批次目录里。
- DC 上 reconcile：`PENDING_SG_BATCH_VERIFICATION:SG integrity/missing artifact:guard.jsonl`，`export_permitted False`（batch map `306d8d61…`）。按审查过的设计（`B-README.md:48、52、54`），缺少证明的批次被隔离，原始 PASS 不能恢复资格；现有代码没有能让它通过核对的路径，也不能重跑这些行（`dc_single.py:248–254` 对原始 PASS 的 attempt 一律跳过）。
- 审查者决定（2026-11-09）：方案 (a)，修改 `sg_reconcile`，新增 `--sealed-unverifiable-approval`；同时修正 13.13 的竞争，并给驱动 `run-plan-batch.py` 加 `--retry-rows/--retry-approval`（列表中任何一行不是 INCOMPLETE 就整体拒绝）。审查 zip `s2-d2fix.zip` `90a9ce61…`；用户提交 `s2-orchestration` `95aa18c68de3a5dd349a7b800b4e6cd631ed828e`；`S2-SHA256SUMS` `11217830bed29a12a70d16cabe2689a140b1dcb040a86a7c9204bc35e485d437`。部署到 DC 和 SG 后均 `DELIVERY_OK locked`，旧文件备份在 `orch-backup-20261109-d2fix`。
- 回归：用新代码在私有 mount namespace 里对 5 个已核对批次（s2f-a1 198、s2f-a2 38、s2f-b1 5、s2f-c1 5、s2f-d1 87 次运行）重新 reconcile，结果与真实记录逐字节相同（`RECONCILE_REGRESSION_IDENTICAL`），副本随后删除。
- 映射（2026-11-09T14:14:29Z）：先模拟、经审查者确认后正式执行。48 次运行（47 次原始 PASS 和 row 379）映射为 `SG_BATCH_UNVERIFIABLE_SEALED`、`effective_outcome=INCOMPLETE`、不可进入分析；原始 `run.json` 不动。新 batch map `d6334b695df214936ea5c979826fca3de164efe97a4ec5aa74a5a2b327ea7434`；旧 map 原样存档为 `batch-map-fl2sg20261109T12265593927fc5.superseded-306d8d6169f9258b.json`（`306d8d61…`）；`reconcile-ledger.jsonl` `faf68705dc87ed82076a96d930eabf11897e756e604abe6bc2488706afcc540f`。
- 重跑：s2f-d3，驱动 `--rows 332-400 --retry-rows 332-379 --retry-approval …`。dry-run 为 RETRY 48、NEW 21、SKIP 0，经审查后执行。
- **规则**：同一个批次的运行，要么全部重跑，要么全部不重跑；重跑的理由只能是批次层面的证据失败，与运行结果无关；原来的 attempt 原样保留，作为隔离数据列入报告，不进入分析。s2f-d2 的 47 次原始结果全部为 PASS，不存在按结果挑选的可能。

### 13.16 s2f-d2 期间 SG 上的环境变化，以及手工删除 9000 规则（偏差，披露）
- 12:45:43Z，操作员在 SG 上做了与实验无关的 VPN 工作：加了一条 ufw 规则（UDP 51821，只允许一个对端地址，comment `WG DE2 QFLink`），并建立了 WireGuard 接口 `wg-de2`（到 s2f-d2 结束时共 rx 15 KiB / tx 12 KiB）。没有安装软件（apt 历史中没有新记录，SG 上不存在 frr）；BIRD 不变。
- 后果：`user.rules` 不再等于开批时的值，finalize 按设计停在 ufw 回滚处（13.15）。
- 随后操作员在 `sg_batch` 之外手工执行了与批次配置相同的 `ufw --force delete allow in on enp1s0 from <DC> to <SG> port 9000 proto tcp`；与 `ufw-show-added-before.json` 对比，唯一差别是那条 WG 规则。这违反了"防火墙只由 sg_batch 开关"的规则，记为偏差。
- `user.rules`：`3d9191e9…` → 新基线 `26c8f14af225abee549e5fe79d94c092eed6ad032d4b252523d28b8b957142b5`（含 WG 规则，已审阅），s2f-d3 以它为 `--ufw-reviewed-rules-sha256`，结束时恢复到它。s2f-d3 的只读环境记录：`s2f-d3-env-start.txt` `e3537d56…`，`s2f-d3-env-end.txt` `0771f3f1…`。
- 今后：SG 批次开着时不在 SG 上做任何网络、防火墙或软件改动。
- 补记：2026-11-08T04:34Z SG 上执行过 `apt-get install tailscale=1.104.5`；当时开着的只有空批次 `fl2sg20261108T035335179e8e1c`（没有任何运行），不影响数据。

### 13.17 其他操作事件（披露，均不影响数据）
- **驱动被重复启动（s2f-d2）**：启动命令被粘贴两次。第一个驱动按顺序运行 rows 333–337（executor 时间互不重叠）；第二个驱动 12:32:04Z 启动，以 `>` 覆盖了同一个日志文件 `s2f-D2-driver.log`（前段丢失），到 row 336 时 `dc_single` 取锁失败（`[Errno 11] Resource temporarily unavailable`），12:33:05Z 停下，没有建 attempt，也没有写停批标记。审查者随后误判为两个驱动并存，用 `pkill -n` 杀掉的实际是第一个驱动；它当时正在跑的 row 337 未受影响，正常完成。确认没有活动单元、没有新停批标记后，用带 `pgrep` 保护的命令重启驱动。之后所有启动命令都带这层保护。（s2f-d2 的这些 attempt 后来全部被隔离并在 s2f-d3 重跑。）
- **粘贴到错误的终端**：09:07Z 一段 DC 输出被粘贴到 SG 终端，bash 只报了 command not found 和语法错误；其中 `>=` 在 SG 的 `/root` 下建了一个 0 字节文件 `=`，确认为空后删除。当时没有开着的批次。
- **手册 `RUNBOOK-formal.md` 的两处错误**：交付核对的 `verify_s2_delivery('.')` 会被 `common.canonical` 拒绝（要求绝对路径），改用绝对路径后 `DELIVERY_OK`；手册写的 `tools/sg-batch-snapshot.py` 在 SG 上不存在，快照沿用 pilot 的手工格式。
- **DC 路由表**：除去 SG 的路由外，还有两条同参数（`mtu lock 1400 advmss 1360`）的同网段邻居路由，来源不明（操作员不记得，可能是 MTU 排查期间所加），不在 DC 到 SG 的路径上，正式运行期间未改动。
- **块 C 的磁盘**：开始前 DC 剩余 6309249024 字节，低于手册建议的约 6.5 GiB。核对 `s2_support.disk_free_ok`：门槛是"剩余 + 本行已复制的 payload ≥ 4 GiB"，足够，没有删除任何文件。运行中最低剩余 4291522560 字节。

### 13.18 描述性补充分析（不属于预登记）
- CP1 承诺但不在预登记假设里的两类测量（每个组件的 CPU 用量；隔离延迟、重新分派成功率、校验开销与省下的派单），写成单独的描述性脚本 `analysis/descriptive/`。审查 zip `s2-descriptive.zip` `018d7f9c…`；用户提交 `s2/analysis` `5477531c92dc0de6e6f1f91c944100f94ba13ed9`，时间 2026-11-10 07:44:27 +0800。这个时间在正式运行结束之后、**预登记分析运行之前**，此前没有人看过任何汇总结果；定义只用合成数据测试过。
- 只取每个正式行选中的、`analysis_eligible=true`、所在批次 `export_permitted=true` 且为 VERIFIED 的 attempt；其他 attempt 列入排除清单。
- 数据缺口：正式运行没有记录任何内存用量（计数文件和 guard 采样里都没有 memory.current / memory.peak），所以 CP1 承诺的内存用量**无法报告**，只报告 `memory_events` 的限额事件次数。短命角色（含 Coordinator）没有结束计数，CPU 只给单独标注的下限。调度器定时检查做出的隔离只写进 `coordinator.log`（秒级），只计数，不算延迟。

### 13.19 预登记分析的执行（偏差：运行环境）
- 顺序：正式运行在 2026-11-10 07:15 +0800 全部核对完毕；描述性补充提交 `5477531`（07:44:27）；锁定记录 13.11–13.18 提交 `bd88e8a3c3d01e373c9a30f0c9825d8204ad1bcc`（07:51:33）；导出工具提交 `159d2f3ab2308a47404dcfdde1085cbb1246887e`（08:48:21）。在此之前没有人运行过预登记分析或看过任何汇总结果。
- 代码冻结核对：`git diff f5163ff d0e167e` 和 `git diff d0e167e bd88e8a` 在 `analysis/trustan`、`analysis/analyze.py`、`analysis/tests` 上都为空；`hypotheses-s2.json` 在 `d0e167e` 之后没有变化（`f5163ff`→`d0e167e` 只改 `s2_locked_parameters` 的三行）。`159d2f3` 只新增 `analysis/export/`。
- 输入筛选（新增，审查通过）：分析代码的 `discover_runs`（`trustan/runs.py:287–299`）会读取目录下所有含 `run.json` 的目录，自身不挑选 attempt；因此新增导出工具 `analysis/export/s2_export.py`。它只复制每个正式行**选中的** attempt，要求外层 `orchestration.json` 和 batch map 都为 `VERIFIED`、`analysis_eligible=true`、`run.json` SHA-256 一致，batch map `export_permitted=true`，且每个条件的数量正好等于 `expected_runs`；任何一项不符就不写任何东西。审查者决定：导出不包含 INCOMPLETE 和隔离的 attempt，分析报告改为附上导出的排除清单。
- 打包：`git -c core.autocrlf=false archive … 159d2f3`（`analysis/analyze.py`、`trustan`、`tests`、`tools`、`hypotheses.json`、`hypotheses-s2.json`、`requirements.txt`、`export`、`descriptive`）→ `s2-analysis-prereg.zip` `e16708916c9863f6a773475b6d08b54b70a9ecb5205a40a8e19b66812b3913c3`，其中 `hypotheses-s2.json` `c972a141bf569f68cd35562c9a756ecd2287d3be5ea835b96cf8b65e8c9f5367`。DC 上解到新目录 `analysis-prereg/`，不覆盖已有内容；`DELIVERY_OK locked`（`S2-SHA256SUMS` `11217830…`）。
- 导出（DC，标准库）：`export-20261110a`，`EXPORT_OK runs 400 excluded 107`，PASS 397 / FAIL 3；排除：pilot 57（53 个 pilot 加 4 次 pilot INCOMPLETE 的原始 attempt）、`not_selected` 2（rows 198、332 的原始 INCOMPLETE）、`sg_batch_unverifiable_sealed` 48（s2f-d2，含 row 379 的原始 attempt）；涉及 6 个批次（7 个去掉 s2f-d2）。`SHA256SUMS` `8f31cf1c7ed51e8900808fe6b7ac7b70968f85646caa9f325c0990788fa477e4`；压缩包 `export-20261110a.tar.gz` `33f54dec3d915dd09722bf351e0492ec743f1548d1adb5792f6bc86e9e7505b6`（355370898 字节）。
- **偏差：分析的运行环境。** 计划是在 DC 或用户工作站运行。DC 没有 numpy；按审查决定不在 DC 上安装。工作站上的三个 Python（3.14、3.13、uv 3.12）也都没有 numpy。于是分析在审查者的隔离 Linux 环境中运行：Python 3.13.18，numpy 2.5.3，scipy 1.18.1，matplotlib 3.11.2（均满足 `requirements.txt`）。运行前：导出压缩包 SHA-256 与 DC 一致，解开后 `sha256sum -c SHA256SUMS` 全部通过，400 个运行目录；在同一环境中冻结测试 165 个通过 164 个，唯一失败的是已知的 `test_delivered_config_refuses_until_the_lock_appendix_is_filled`（它断言 HET 速率为 null，而锁定值为 1048576）。分析代码、配置和输入都由 SHA-256 固定，运行环境只影响数值库版本；置换检验为 Monte Carlo，独立复现时 p 值的末位可能略有差异。
- 运行：`analyze.py <export>/runs -c hypotheses-s2.json -o prereg-out`，exit 0，"400 runs (400 valid, 0 INCOMPLETE)"；§7.5 输入检查通过（每个条件的有效运行数等于预期，HET 速率和预算等于锁定附录）。
- 输出：`results.md` `c84aff4e7282b7be79fc062db6d757b84f3a7514968bada2718d766b6e086ade`，`results.json` `2c9fe6832dab57b940434a884af3c3160a51595d1fe2335c7dc677bec3b82963`，`confirmatory.csv` `8f52dcbf98785707d0100dbf454fd1d7d24eb3d859af47a0dccd2dfaf7548dcb`，全部输出的 `prereg-out.SHA256SUMS` `122259a8c6f2cae4423ada60a93200f20d82768e10cfac23053c61b1af3a81c0`；回传包 `s2-prereg-results-20261110.tar` `d0ada13d461b921c0ca5b932cd4c3eeb065fa25947704ccc45d42597312989d4`（含输出、日志、环境版本、冻结测试日志、导出 manifest 和排除清单）。
- 结论（照 `results.md` 原样记录，解释放在报告中）：
  - H3a′ SUPPORTED：K01（repeat3）20/20 对 K02（dual-trust-adaptive）1/20，差 0.95，Newcombe 95% [0.704, 0.991]，Holm p = 1.22×10⁻⁹，阈值 0.5；
  - H2b′ SUPPORTED：完成时间中位数 14.9 s 对 18.6 s，Δ −3.68 s [−4.09, −3.39]，Holm p = 3×10⁻⁵，阈值 1.86 s；
  - H2b″-a SUPPORTED：重传比例 0.0352 对 0.121，Δ −0.0859 [−0.0859, −0.0742]，Holm p = 3×10⁻⁵，阈值 0.01；
  - H2b″-b SUPPORTED：0.0312 对 0.121，Δ −0.0898 [−0.0898, −0.0781]，Holm p = 3×10⁻⁵，阈值 0.01；
  - 9 个性质假设（P-H3a′-F1、P-PM、P-TEMP、P-SH、P-HET、P-ATK 四种）全部 target met，每项 20/20 或 10/10。
  - 记录在案、报告中要说明的观察：默认 dual-trust-adaptive 对 on-off 攻击者只隔离 1/20（与 S1 的 H3a 一致），H3a′ 的成立来自 repeat3 配置；描述性的 greedy round-robin 完成时间中位数 13.5 s，快于 dual-trust-adaptive 的 14.9 s（H2b′ 只与 static round-robin 比较）；诊断表中 static round-robin 有 5 次运行的检查点与事件日志对"是否降级"记录不一致（记录方式差异，不进入任何假设）。
- 可选复现：将来在装有 numpy/scipy/matplotlib 的工作站或 DC 环境中，用同一个导出包和代码包重跑，对比 `confirmatory.csv` 与判定。

### 13.20 描述性补充的执行（不属于预登记，不做检验）
- 代码：`analysis/descriptive/`，提交 `5477531`（在预登记分析之前）；随 13.19 的代码包 `e1670891…`（`159d2f3`，相对 `5477531` 只新增 `analysis/export/`）放到 DC 的 `analysis-prereg/`。在 DC 上用标准库运行（`python3 -I -X utf8 -B`），读取 `/root/capstone-demo/s2/attempts` 和 `sg-return`，选择规则与导出工具相同：纳入 400，排除 107（pilot 57、`not_selected` 2、`sg_batch_unverifiable_sealed` 48），与 13.19 的导出一致。
- 第一次：`descriptive-20261110a`，exit 0；`descriptive-20261110a.SHA256SUMS` `3e61f0c259a852c162bfef530121599772e38e74e1dd2778c6c1fd5517cb5216`，回传包 `descriptive-20261110a-return.tar` `0149e395f74321655d64a4bc1d057aff479ea9ed53464c99a09f2fc3d97eeac2`。`sg_background_per_batch.csv` 每个批次都是 `snapshot file missing`：脚本按批次 ID 找 `snap-<批次ID>-{start,end}.txt`，而 SG 的快照按批次名保存（`snap-s2f-a1-start.txt` 等）。
- 第二次：把 6 个批次（s2f-a1、a2、b1、c1、d1、d3）的 12 个快照文件用 `cp -p` 复制到新目录 `sg-snapshots-byid/`，按批次 ID 命名，原文件不动；输出写到新目录 `descriptive-20261110b`，exit 0；`descriptive-20261110b.SHA256SUMS` `7068bcf82d0eb845a00eeda7d18d053d93644396179f736a17b196a26e8b4aa7`，回传包 `descriptive-20261110b-return.tar` `b4fc4ff8faffdd5b0282d39d696819793a1a1cd38c507b8044d1ac20d44e47dc`。与第一次逐个比较：除 `sg_background_per_batch.csv` 外所有文件逐字节相同。
- `sg_background_per_batch.csv`（第二次）：6 个批次的 status 都是 `ok`，但解析器没有从快照里取得任何数值（每个批次 9–14 行未识别），表中没有差值。手写快照的格式与解析器的语法不一致。决定：不再修改描述性代码；报告中的 SG 背景负载采用 13.18 已经人工核对的数字（wg0 每批不到 1 MB，sing-box 每批 0.1–4 CPU 秒，NRestarts 为 0），并注明脚本未能解析手写快照。背景负载只用于披露，不进入任何结论。
- 记录在案的缺口（`SUMMARY.json`）：内存峰值和当前值在任何地方都没有记录（只有 `memory_events` 的事件计数）；短生命周期角色（coordinator、prepare 等）没有结束计数器，coordinator CPU 只有下界；SG 的 Sender 服务整个批次，只能按批次报告 CPU；调度 tick 中决定的隔离只在 `coordinator.log`（秒级精度）里，只计数、不算延迟；3 次运行缺少验证开销计时。
- 主要描述性结果（中位数，报告中解释）：
  - CPU 秒/运行，64 MiB / 256 MiB / 1 GiB：Receiver 1.9 / 12.8 / 136，每个诚实 agent 0.43 / 1.6 / 6.6，NATS 0.55 / 1.4 / 7.9；攻击类 agent 约 0.08（64 MiB）。SG Sender 每批 6.0–41 CPU 秒（a1 41.1，a2 9.2，b1 6.0，c1 30.3，d1 18.0，d3 15.2）。
  - Receiver 的 BLAKE3 块校验：64 MiB 约 0.17 s，256 MiB 约 1.24 s，1 GiB 约 3.94 s（每块约 0.65–1.2 ms）。
  - 从第一次安全失败到隔离：dual-trust-adaptive 对持续恶意和各类攻击大多约 0.01–0.09 s（X27 约 0.40 s）；repeat3 在 K01 约 0.79 s；verification-driven-fixed（K03）约 0.36 s；cp1-fixed 在 X15、X20–X30 约 0.5 s（X05、X18 约 0.08 s）。
  - 隔离状态：K02 有 19/20 次运行出现安全失败但未隔离攻击者；static round-robin（X02、X12）、performance-only（X03、X13）和 cp1-additive 在共享网络故障场景（X16）没有隔离攻击者；cp1-fixed 在共享网络故障场景（X15）5 次运行都隔离了诚实的网络故障 agent（共 8 个 agent 次），dual-trust-adaptive 和 verification-driven-fixed 在同一场景（K01–K03）没有隔离诚实 agent。
  - 安全失败块的重新分派：大多数条件 100% 由其他 agent 完成；K01 0.864，K02 0.966，K03 0.824，X03 0.990（3 块未完成，即 3 次 FAIL）。
  - 隔离之后分派给被隔离 agent 的次数：64 MiB 和 256 MiB 条件为 0（G01 有 1 次运行为 1）；1 GiB（G02）每次运行 11–12 次。原因（G02 五次运行的 `events.jsonl` 核对）：dual-trust-adaptive 的隔离有 30 s 期限，期满后 agent 进入 probation，拿到一个块，校验失败（`hash_mismatch`）后再次隔离；G02 每次运行约 6 分钟，因此每次运行有 12 次隔离、11–12 个 probation 块，全部被拒绝，没有一个被接受，输出都通过校验。这是设计行为，在报告中说明。

### 13.21 锁定后补充运行的登记：netem（X32–X34）（开跑前登记；执行结果另起条目记录）

- 性质：预登记 v0.3.1 已定义的描述性条件（§4.4 第 229 行、§5.3 第 309 行）。锁定时编排程序中没有实现
  （s2_support.phase_allowed 拒绝），锁定配置的 expected_runs 为 0，不属于已完成的预登记分析。主分析
  （13.19）和描述性补充（13.20）完成之后，作为补充运行执行：只做描述，不做检验，不进入 Holm 家族。
  已有 400 次运行的数据、导出和结论不受影响。

- 定义（不改动锁定文件）：
  - 正式运行：锁定的 plan.csv 第 401–415 行（phase 5-netem；run_id、种子 26110000 + rep × 1000、
    PM、dual-trust-adaptive、4 个 agent、64 MiB、chunk 256 KiB、lease 10 s，与 plan 相同）。
  - pilot：pilots.csv 的 pilot 42–50（种子 26100420–26100500），每个剖面 3 个。
  - 运行类型 s2-supplement 和 s2-supplement-pilot；attempt 父目录 /root/capstone-demo/s2/attempts-supplement/
    （编排程序拒绝补充类型使用其他目录，也拒绝正式类型使用这个目录）。正式类型 s2 和 s2-pilot 对 netem
    仍然拒绝（phase_allowed 未改）。

- netem 实现（§4.4 原文："只作用于 DC 入方向，u32 只匹配 src SG/32 sport 9000"）：
  - 每次运行由 dc_single 的 executor 在 SG fixture 探测之后、第一个 agent 启动之前施加：
      modprobe ifb numifbs=0；modprobe sch_netem；modprobe act_mirred；modprobe cls_u32
      ethtool -K eth0 gro off（原来为 off 时不动）
      ip link add ifbs2 type ifb；ip link set dev ifbs2 up
      tc qdisc add dev eth0 handle ffff: ingress
      tc filter add dev eth0 parent ffff: protocol ip prio 10 u32 match ip src <SG>/32
         match ip sport 9000 0xffff action mirred egress redirect dev ifbs2
      tc qdisc add dev ifbs2 root handle 1: netem <剖面>
    剖面：netem-delay50 = delay 50ms 5ms；netem-loss05 = loss random 0.5%；
          netem-rate20 = rate 20mbit limit 1000。
  - jitter 使用 netem 默认的均匀分布（不加分布表），可能造成乱序；照预登记，不做任何调整。
  - 运行结束时（所有角色停止之后）按所有权回执精确清除：删除 ingress qdisc 和 ifbs2，GRO 恢复为回执
    记录的状态并核对；现场配置与回执不一致时不删除任何东西，判清除失败。另有 finalizer 和 watchdog
    定时器（运行上限 + 2 × 收尾 + 120 s）做同样的精确清除。
  - 编排程序：s2_netem.py、s2_supplement.py、S2-SUPPLEMENT-PARAMETERS.json（新文件）；dc_single.py、
    s2_support.py（交付清单）、sg_reconcile.py（补充预算提案；补充正式运行的 analysis_eligible）、
    s2_check.py（补充检查）。dc_single.py 中补充类型才执行的部分：netem、内存峰值；正式类型的行为不变
    （118 行 argv 逐字节相同，104 行真实二进制核对通过）。提交 `00685897ff9c11448b4f7a982ab61f933830573a`（2026-11-10 13:43 +0800），审查者 2026-11-10 审查通过（审查包 `s2-supplement-netem-v2.zip` `33f168f65ada391266ae856013a37f9cbdf909343acc098604bf5f064fdf2bfb`）；S2-SHA256SUMS `670c76813b8e8d793481e8b4a5a148f621717325524cee67deb1f6dfb10b3460`；`common.py` 未改（`2dfb252c…`）。

- GRO（审查决定 1，选项 i）：netem 运行期间关闭 eth0 的 GRO，理由是预登记的 "loss 0.5%" 指每个包的丢包率，
  GRO 开着时 netem 丢的是合并后的包。**已知差异**：作为对照的正式运行（B01 等）是在 GRO 开着的情况下
  运行的；描述性比较时注明这一点。

- 内核模块（审查决定 2）：加载 ifb（numifbs=0，不自动生成 ifb0/ifb1）、sch_netem、act_mirred、cls_u32，
  四个都用显式 modprobe（确定、可记录），加载后保留、不卸载。每次运行记录 lsmod 的前后变化。这是对 DC
  的永久改动。

- 有效性判据（写代码之前确定；不满足即判 INCOMPLETE（harness），不算数据，重试需审查者同意）：
  1. filter 的 mirred 计数 > 0 个包，且字节数不小于文件大小（67,108,864）；
  2. ifbs2 上 netem 的平均包长（sent 字节 ÷ 包数）≤ 1500；
  3. 运行结束时（清除之前）GRO 仍为 off；
  4. 运行前后 ip -4 route show <SG> 与规整后的 ip -4 route get <SG> 一致（mtu lock 1400 的路由不变）。
  清除失败另判 teardown 失败（cleanup_complete 为 false）。

- 描述性证据（每次运行，存在运行目录）：netem-before/applied/after/summary/cleared.json 和所有权回执：
  tc -s 原始输出、mirred 与 netem 计数、平均包长、ethtool -k 的 GRO/LRO、nstat -asz 的主机计数差值
  （TcpRetransSegs、TCPSACKReorder、TCPRenoReorder、TCPTSReorder 等；是整个主机的计数，不只这次传输）、
  施加前后到 SG:9000 的 TCP 建连时间、ifb 设备列表、lsmod。

- 内存峰值（审查 C；锁定后新增的描述性证据）：只在补充运行里记录每个 DC 角色和 slice 的内存峰值
  （memory-peak.json：cgroup v2 memory.peak 在每次 guard 观测时采样取最大值，并在 unit 停止前再读一次；
  cgroup 已不存在时改读 systemd 的 MemoryPeak；读不到记为 null 和原因）。只是证据，不影响 outcome、有效性
  判据或资源上限。正式运行（400 次）没有记录内存（13.20 的缺口），补充运行的内存数据不能回溯到正式运行。

- 预算：按预登记规则 ceil(max 完成时间 × 3 / 10) × 10，三个剖面各一类，由
  sg_reconcile.py s2-supplement-budget-proposal 从各自 3 个 pilot 计算（要求 PASS、VERIFIED、netem 有效）。
  写入 S2-SUPPLEMENT-PARAMETERS.json（status locked），不改 S2-LOCKED-PARAMETERS.json。
  pilot 预算（profile.s2.supplement-pilot.json）：各 600 s（审查者 2026-11-10 同意）。
  三个预算、提案的 SHA-256 和附录提交记录在执行条目中；附录锁定之前，编排程序拒绝补充正式运行。

- 批次：n1（pilot 42–50）、n2（第 401–415 行），各为一个 SG 批次，沿用正式运行的批次、核对和整批规则
  （INCOMPLETE 只在审查者同意时重试；FAIL 是有效数据，不重跑）。批次 ID 与证据的 SHA-256 记录在执行条目中。

- 磁盘（审查决定 3）：删除 DC 上解开的 analysis/export-20261110a/（attempts 的派生副本；删除前核对
  其 SHA256SUMS = 8f31cf1c…，与 13.19 一致）。导出的压缩包 export-20261110a.tar.gz 保留在 DC，
  SHA-256 33f54dec… 与 13.19 一致。删除 fixtures/1gib/source.bin（删除前 sha256sum 与 fixture.json 均为
  369d49c2…，回执保留；可用 fixture64.py --s2-fixture 1gib 按固定 SHA 重新生成）。256 MiB fixture 保留。
  删除前后的 df 记录在执行条目中。attempts、sg-return 均不改动。

- 分析：新目录 analysis/supplement/，计划只用标准库；若需要第三方库，则照 13.19 在隔离环境中运行并在执行条目中
  注明。只读使用冻结的 trustan 指标函数，报告 §7 指标的中位数和 IQR。补充分析核对每个 run_id 都属于
  plan 第 401–415 行，并读取 netem-summary.json 的 effective。

- 时钟证据：沿用 clock-bound-s2.json（有效至 2026-11-19T09:00Z），n1、n2 须在此之前结束。
- CP1 拓扑（T01、T02）：用户 2026-11-10 决定继续实现；开跑前另立条目登记。若 2026-11-22 之前不能运行 pilot，
  则停止，T01、T02 报告为"已实现但未完成正式运行"。

### 13.22 netem 补充运行的执行（X32–X34；13.21 的执行记录）
- 编排提交：`00685897ff9c11448b4f7a982ab61f933830573a`（13.21 登记的版本）；`126dcc13c7d47ba2afbbdfde9c11383a8183fd82`（rx-gro-hw 修正，见下，S2-SHA256SUMS `4b93528f1353c6f3d903a39a0c8f4be2b5205263416fe5cb3b828c186038dfc5`）；`d0e852f35b07d138d22aa5224fa94009ba85abbd`（补充附录锁定，`S2-SUPPLEMENT-PARAMETERS.json` `13394b45ee9737bae581f91a0b907c755280959410ff23c0610871c3681bc91d`，S2-SHA256SUMS `ee4a5da97f11cff7f0778b6cca59a917facd1b75d6352b080366a70c2d6defdf`）。每次部署到 DC 和 SG 前都备份原编排目录（`orch-95aa18c`、`orch-netem-v2`），两边 `DELIVERY_OK`；DC 上 `s2_check` 全部通过。
- 磁盘（DC）：删除前可用 2,938,433,536 B；核对 `export-20261110a.tar.gz` = `33f54dec…`、`export-20261110a/SHA256SUMS` = `8f31cf1c…` 后删除解开的导出目录，可用 4,740,071,424 B；核对 `fixtures/1gib/source.bin` 与回执均为 `369d49c2…` 后删除，可用 5,813,817,344 B。导出压缩包、attempts、sg-return 未动。
- 补充 pilot profile：`profile.s2.supplement-pilot.json` `67502eb846c9156df8cf0216a5b767f0df865f469bf6eaca3cf691a4fad4bb32`（三个 netem 类别的 pilot 预算各 600 s），DC 与 SG 相同。
- SG 防火墙基线：n1 之前 `user.rules` 由 `26c8f14a…` 变为 `1f18d096cc6fe26d23107691a3dc31ebc0a9dcba8227732d05d71cc20d71c28c`。审查结论：变化是用户的家用 IPv6 转发（`Default routed` 改为 deny；新增 wg0→enp1s0 与 enp1s0→wg0 两条转发规则）和 iBGP 会话 `ibgp_de2`（2026-11-09 12:49 UTC 建立，BIRD 没有重启），与实验无关，不涉及 9000 端口。以 `1f18d096…` 作为审阅基线；n1、n1b、n2 三个批次前后都等于这个值，BIRD 各会话的建立时间都没有变化。
- **偏差：rx-gro-hw。** n1（`fl2sg20261110T064449b1540669`，batch-start `dc9317eb…`）的第一次运行 pilot 42（`S2-PILOT-netem-delay50-X32-r1`，06:48Z）被有效性判据 `mean_packet_le_1500` 拦下：平均包长 5,285 B（mirred 69,885,136 B / 13,593 包）。原因：DC 的 virtio_net 除了通用 GRO 还开着 `rx-gro-hw`，宿主机合并后的包仍然进入 netem。清除按设计完成（`cleanup_complete` 为 true，GRO 恢复），驱动在第一行停下。这次 INCOMPLETE 作为 harness 失败原样保留在 n1，不计为数据，attempt 目录未改动。n1 随即结束：batch-end `81150c7f4db16591ffae231e0893211f94f088ad26699cf18ce094fc0dc2128f`，回传包 `b6e5b1ec…`，batch map `a83ce65bcb355f071594697d27d264f823c4110b3e2e33039f44120ddd02a6b9`（export_permitted true）。修正（`126dcc1`）：`rx-gro-hw` 和 GRO 同等记录、关闭、恢复、核对，回执 schema 升为 v3，新增有效性判据"运行结束时 rx-gro-hw 仍为 off"。修正在任何有效数据产生之前完成；预登记的 netem 剖面和原有判据都没有改动。
- n1b（`fl2sg20261110T074832fad77f80`，batch-start `617c26cd…`）：pilot 42 经审查者同意重试（`--retry-approval "reviewer 2026-11-10 approved retry of pilot 42 after the rx-gro-hw fix"`，attempt `S2-PILOT-netem-delay50-X32-r1-retry1`），之后跑 43–50。9/9 PASS，9 次 netem 全部有效（五项判据都满足）：平均包长 1,400–1,403 B，GRO 和 rx-gro-hw 都是 on→off→on；delay50 下到 SG:9000 的建连时间从约 6.4–6.9 ms 变为 54–59 ms，loss05 和 rate20 下不变。batch-end `d6ae1f77042fcc50c65174df30f9497d24aa6b1d12c9ab1e3647fb44685ea73e`，回传包 `1bcf2dc1…`，batch map `210821a2f3e23caa53ddd6ab32ac83a8bf8fdcb601b4fcede3ceeb2fdbc4069c`（export_permitted true，reconcile exit 0）。
- 预算（预登记规则 ceil(max × 3 / 10) × 10，`sg_reconcile.py s2-supplement-budget-proposal`，每类 3 个 PASS、VERIFIED、netem 有效的 pilot）：

  | 类别 | 完成时间（s） | 预算 | 提案 SHA-256 |
  |---|---|---|---|
  | delay50 | 16.552 / 16.471 / 16.435 | 50 s | `a292dea7c2dacd11e9e427a58fd1f8e7f4745c08d3efa86c85bd62600729374d` |
  | loss05 | 15.136 / 15.499 / 15.170 | 50 s | `3909cef28b5d95531b560635ac30e4820829fff37a3e351e777aa128d6e54151` |
  | rate20 | 67.141 / 62.013 / 70.521 | 220 s | `bacfd7adc7d71c5b32bd54d732d1622ace71093fd3e22e091d272450ac547441` |

  审查者 2026-11-10 同意，由 `fill_supplement_appendix.py` 写入附录（`d0e852f`）。
- n2（`fl2sg20261110T082044ae8717fe`，batch-start `5b3aea84…`，正式 profile）：plan 第 401–415 行，08:31–08:48Z，15/15 PASS，0 FAIL，0 INCOMPLETE；15 次 netem 全部有效：平均包长 1,399–1,403 B，delay50 建连时间多约 48–52 ms。batch-end `5b35759db672e9aea4843e2fb3749839b15b8d6855251301ac0191fc41ed4b77`，回传包 `ff1a6b3785ea9553cabfccc0bd0fe68d90185c25f8ab58646788ab490f31bdf5`，batch map `8474be840c68a23c4431d8bbf04deb088044b509dd39a48e42976501291546d3`（export_permitted true）。
- SG 背景负载（手工快照 `snap-s2n-*-{start,end}.txt`）：每个批次 wg0 收发各不到 40 KB，sing-box CPU 增加 0.2–0.4 s，NRestarts 0。
- 描述性证据的限制（报告中说明）：DC 的 `nstat` 是整机计数，而且只看得到 DC 自己的重传。丢包发生在 SG→DC 方向，重传由 SG 的 Sender 负责，所以 loss05 下 DC 的 `TcpRetransSegs` 没有明显增加，不能作为丢包证据。每次运行另记录了各角色的内存峰值（`memory-peak.json`，例如 delay50 pilot 中 Receiver 约 82 MB、整个 slice 约 152 MB），只在补充运行中有。
- 操作说明（不影响数据）：RUNBOOK 中预算提案的 `--pilot-dir` 原写为相对路径，工具拒绝（要求绝对路径），改用绝对路径重跑，没有产生任何运行或改动。终端偶尔吞掉多行命令的最后一行，之后的命令都改成单行。
- 下一步：补充分析（`analysis/supplement/`），照 13.21 的分析条款，结果另立条目记录。

### 13.23 netem 补充分析的执行（描述性，不做检验）
- 代码：`analysis/supplement/`，提交 `7937ae90cb008de6da4ef9f3a414be65b3f886fc`。只用标准库，只读调用冻结的 `trustan` 指标函数和 13.20 的描述性定义，没有加载 numpy。打包：`git -c core.autocrlf=false archive`（`analysis/trustan`、`descriptive`、`supplement`、`hypotheses-s2.json`）→ `s2-analysis-supplement-code.tar` `aab20a42eec2438f7ebfeb6fa1ff98d6d5a68222e4d3deb9fd26c038df116109`，在 DC 上解到新目录 `analysis-supplement-code/`；冻结的 8 个文件与 13.19/13.20 使用的 `analysis-prereg/` 逐字节相同。
- 运行（DC，`python3 -I -X utf8 -B`）：选入 plan 第 401–415 行 15 次（X32、X33、X34 各 5 次）和对照 B01 的 5 次正式运行；排除 10 次（9 次 n1b pilot、n1 的 pilot 42 INCOMPLETE）；exit 0。输出 `supplement-20261110a`，`SHA256SUMS` `b96ec2ed3d41bfb4466ec1b1b9ff1a33707938232e12ca5684ad24cebce79575`，回传包 `supplement-20261110a-return.tar` `7ecfc9fb698c713288051fb3197df34043c0fa02b7985537642db8a2b74cb1f0`。
- 结果（中位数 [Q1, Q3]，n=5；只并列描述；netem 运行关闭了 GRO 和 rx-gro-hw，B01 没有关）：
  - 完成时间：delay50 16.67 s [16.59, 16.82]，loss05 15.70 s [15.38, 15.78]，rate20 74.01 s [54.2, 89.1]；B01 15.59 s [15.17, 15.70]。
  - 检测率四组都是 1；隔离前的安全失败都是 2 次；从第一次安全失败到隔离 0.04–0.09 s（B01 0.092 s）。
  - 重传比例：delay50 0.0156，loss05 0.0117，rate20 0.234；B01 0.0117。lease 超时和 write_failed 都是 0。
  - rate20：被安全失败或超时影响的块由其他 agent 完成的比例 0.66，隔离后仍分派给被隔离 agent 2 次（中位数）；其他三组分别是 1 和 0。rate20 的单次运行超过 30 s 的隔离期限，与 13.20 G02 的 probation 现象一致；原因待用事件日志核对后在报告中说明。
  - Receiver 的 BLAKE3 块校验约 0.16–0.17 s，在四组中相同。
  - netem 证据：平均包长 1,398.7–1,403.0 B；loss05 每次被 netem 丢弃 257–268 个包（丢弃比例中位数 0.513%）；delay50 建连时间增加中位数 50.3 ms。
  - 内存峰值（只在补充运行中有）：Receiver 约 82 MB，agent 约 10–13 MB，coordinator 约 19 MB，NATS 约 12–16 MB，整个 slice 约 149–162 MB。
- 限制：n=5，没有检验和区间估计；DC 的 `nstat` 是整机计数，看不到 Sender 的重传；与 B01 的对照混有 GRO/rx-gro-hw 的差异。

### 13.24 netem 补充运行的只读诊断（描述性，不做检验）
- 代码：`analysis/supplement/s2_supplement_diagnosis.py`，提交 `66b25c5`（测试 12 个，合成数据）。只用标准库，只读调用冻结的 `trustan` 解析函数和 13.20 的描述性定义；选取规则与 13.23 相同；结果与 `trustan.s2.retransmission`、`descriptive.reassignment_rows`、`descriptive.isolation_rows` 交叉核对，不一致就停止且不写输出。打包：`git -c core.autocrlf=false archive`（`analysis/trustan`、`descriptive`、`supplement`、`hypotheses-s2.json`，提交 `cd64c38`）→ `s2-analysis-supplement-code-b.tar` `9c7998dd468d9f65b01877fae29a5e1fa8d2365615b1cc273acbfa905e684419`，在 DC 上解到新目录 `analysis-supplement-code-b/`；冻结的 8 个文件和 `s2_supplement_analysis.py` 与 13.23 使用的 `analysis-supplement-code/` 逐字节相同。
- 运行（DC，`python3 -I -X utf8 -B`）：20 次运行（X32–X34 各 5 次，B01 5 次），attempt ≥ 2 的派单共 351 次；exit 0。输出 `supplement-diagnosis-20261111a`，`SHA256SUMS` `9edf6c98084cae4563d1416234993d9ef25a79639ca3160d12c6c9a64545a908`，回传包 `supplement-diagnosis-20261111a-return.tar` `dbc92d1992017da968258d2ce89f554943c323c6be1b217af1599d5e1c97c371`。
- 被测系统（`48e12c3`，只读）中一个块再次派单只有三条途径：`retryOrFail` 处理的结果（Receiver 拒收、agent 自报失败、无效回执、write_failed）、lease 超时、密钥撤销；没有调度器主动重派（hedging 或慢 agent）的途径。probation 的状态转换不写入 `events.jsonl`，诊断从派单事件的 `metrics.decision.state` 和 `quarantine.metrics.until` 读取。
- 结果（rate20，5 次运行）：
  - 重传：attempt ≥ 2 的派单共 301 次，其中 277 次在 agent 自报失败之后（诚实 agent 276 次），23 次在恶意 agent 的 `hash_mismatch` 之后，1 次在 write_failed 之后；lease 超时 0。中位数一次运行 60 次重派中 55 次来自诚实 agent 的自报失败。agent 日志中的错误：`io: read/write on closed pipe` 262 次，上传到 Receiver 时 `connection reset by peer` 13 次，`broken pipe` 2 次。delay50 中同一错误引起 5 次重派，loss05 和 B01 为 0。
  - 0.66：分母是第一次失败为安全失败、超时或 agent 自报失败、之后又被派单的块；分子是由从未失败过该块的 agent 完成的块。其余的块都由先前失败过的同一个诚实 agent 完成；没有块由恶意 agent 完成，5 次运行都 PASS。
  - 隔离后分派 2 次（中位数）：全部是 30 s 隔离到期后的 probation 派单，每次都得到 `hash_mismatch`，随即再次隔离（`security_failure_during_probation`）。
  - 诚实 agent 的传输在限速下为什么更常失败，日志不能确定，报告中不推测。
- 限制：只读、描述性；n = 5；不改变 13.23 的任何数值。

### 13.21-T 锁定后补充运行的登记：CP1 拓扑（T01、T02）（开跑前登记；执行结果另起条目记录）

- 性质：预登记 v0.3.1 已定义的描述性条件（§4.5 第 235 行）。锁定时编排程序中没有实现
  （s2_support.phase_allowed 拒绝），锁定配置的 expected_runs 为 0，不属于已完成的预登记分析。netem 补充
  （13.21、13.22）结束之后，作为补充运行执行：只做描述，不做检验，不进入 Holm 家族。已有 400 次运行和
  netem 补充的数据、导出和结论不受影响。

- 定义（不改动锁定文件）：
  - 正式运行：锁定的 plan.csv 第 416–425 行（phase 6-cp1-topology；T01 = normal，四个诚实 agent，lease 2 s；
    T02 = persistent-malicious，evil-agent（tamper 1.0）加三个诚实 agent，lease 10 s；dual-trust-adaptive、
    64 MiB、chunk 256 KiB；run_id 和种子 26110000 + rep × 1000 与 plan 相同）。
  - pilot：锁定后新注册 6 个，pilot 63–68（T01 r1–r3、T02 r1–r3），种子按预登记的 pilot 种子规则为
    26100630–26100680；它们和各自的 agent 种子（按 +1..+8 保守核对）都不与已有种子（plan、pilot 1–62 及其 agent、
    OCCUPIED_SEED_RANGES）重叠（test_topology_support 核对）。注册在 topology_support.TOPOLOGY_PILOTS，pilots.csv 不改。
  - 运行类型 s2-supplement-topology 和 s2-supplement-topology-pilot；attempt 父目录
    /root/capstone-demo/s2/attempts-topology/，不与正式运行（attempts）和 netem（attempts-supplement）共用
    （编排程序三个方向都拒绝：拓扑类型只能用这个目录，正式和 netem 类型不能用它）。正式类型 s2、s2-pilot
    和 netem 类型对 T01、T02 仍然拒绝（phase_allowed、s2_supplement.allowed 未放开）。

- 拓扑（审查决定 2）：角色分开在同一机房的两台机器上。Sender、Coordinator、Receiver、NATS 在 DC，4 个 agent
  在 CP2222。DC 与 CP2222 在同一个二层网段（RTT 约 0.17 ms，ttl 64），不是跨公网的路径。去往 CP2222 的流量
  走 DC 上已有的 mtu lock 1400 路由（1400 字节的 ping 通过，1500 被本机拒发），没有新增路由。SG 不参与。
  - DC 上的监听：NATS <DC>:4222、Sender <DC>:9000、Receiver <DC>:9001（正式运行为 127.0.0.1 和 SG:9000）。
    Sender 是 DC 执行器 slice 里的一个角色（角色名 sender，资源上限沿用 profile 的 sg_sender），经同一个
    resource barrier 启动；它的启动探测与正式运行对 SG Sender 的探测相同（/health 和三个 fixture 样本）。
  - agent 的 argv 与正式运行的差别只有：NATS URL 为 tls://<DC>:4222，另加 -nats-ca、-nats-cert、-nats-key；
    evil-agent 的 -tamper-rate 1.0 和 -fault-log 不变（fault log 在 CP2222 的运行目录）。Coordinator 的差别只有
    -sender http://<DC>:9000、-receiver http://<DC>:9001、-nats tls://<DC>:4222 和它自己的客户端证书。
  - NATS 加密和认证（审查决定 1，已知混杂因素）：拓扑运行的 NATS 使用 TLS（1.2 以上）加客户端证书认证
    （verify_and_map；没有口令和 token），而正式运行使用本机明文 NATS（127.0.0.1:4222）。所以拓扑和正式运行
    的差别不只是"agent 在另一台机器上"，还包括 TLS 握手和加密开销。这是预登记 §4.5 要求的，描述性比较时注明。
    JetStream stream 仍由 DC 预先创建，写入的 CREATE 内容与冻结的 jetstream-create-wire.json 逐字节相同，
    只是经 TLS 发送。

- 证书和权限（审查决定 1）：四个 agent 共用一张证书（CN=s2-topology-agent），作为局限报告：冻结代码（48e12c3）
  中 agent 的心跳、结果和共享任务都使用所有 agent 共用的 subject 和 durable，agent_id 在消息体里，NATS 只能
  按 subject 授权，所以无法把一个 agent 的权限限定为它自己的身份；攻击 agent 和诚实 agent 在 NATS 层的权限
  相同。agent 用户只能发布/订阅冻结 agent 用到的 subject；coordinator 用户（CN=s2-topology-coordinator）
  可用全部 subject。

- 私钥不移动（审查补充要求）：agent 私钥在 CP2222 上生成（0600），只有 CSR 经工作站带到 DC；DC 用 CA 签发后
  只把证书带回。CA、server、coordinator 的私钥在 DC 上生成，不离开 DC。控制通道的 SSH 私钥在 DC 上生成，
  每个批次一把，批次结束后 shred。没有任何私钥经过工作站，也没有任何密钥出现在命令行参数里。拓扑全部结束后
  销毁 CA 私钥（等于吊销）和 agent 私钥。四张证书的 SHA-256 写在 topology.json 里（RUNBOOK 第一部分 C5.4
  生成），topology.json 的 SHA-256 由每个批次回执钉住；这些值记录在执行条目中。

- 控制通道：DC 以 root 经强制命令 SSH 连接 CP2222（端口 40929；authorized_keys 一行：from=<DC>、restrict、
  command=cp2_agents.py；known_hosts 钉住主机密钥），CP2222 的 sshd 未改。cp2_agents.py 只接受严格白名单的
  JSON（probe、start、status、stop、collect；不接受路径、URL 或任意字符串；run_id 和种子来自内置的 16 行表，
  agent 顺序与 s2_support.agents 相同）。DC 先用同一个文件的 parse_request 校验自己发出的请求，并核对 CP2222
  报告的 agent argv 等于按同一模板算出的期望值。agent 用 systemd transient unit 启动，属性照 dc_single.launch，
  资源上限 = profile 的 dc_agent。每个批次一把密钥，批次结束删除 authorized_keys 那一行，并核对 SHA-256
  回到基线。CP2222 控制程序 SHA-256 e5ee364bf02a02e01880f77762abfadfd7e377fe937aaf205ba3517a1f94864a
  （与 DC 交付里的副本相同，每次运行开始时由 probe 核对）。

- 每次运行的顺序（dc_single，拓扑类型才执行的 Executor.run_topology）：路由判据和三个端口空闲；prepare 和 NATS
  版本探测（与正式运行相同）；NATS（TLS）；预建 stream；Receiver；Sender 和它的 fixture 探测；CP2222 probe
  （判据见下）；start 四个 agent 并核对 argv；四个 agent 存活、镜像正确、已监听；Coordinator。Coordinator
  运行期间每 5 s 查询一次 CP2222，agent 退出按正式运行的"required role exited"处理。结束时先停 CP2222 的
  agent 并取回证据（日志、stopped.json、memory-peak.json，tar 和每个文件都核对 SHA-256），再照正式运行倒序
  停 DC 角色。执行器提前死亡时，finalizer 按这次运行的 tag 再发一次 stop。

- 有效性判据（审查决定，写代码之前确定；写入每次运行的 topology-validity.json；任何一项不满足即判
  INCOMPLETE（harness），不算数据，重试需审查者同意）：
  1. 运行前和运行后 DC 上 ip -4 route get <CP2222> 都带 mtu lock 1400、没有 via，且前后一致（审查决定 2）；
  2. nats.log 中的权限违规条数为 0。nats-server 2.14.2 在服务端日志里把违规写成 "Publish Violation" /
     "Subscription Violation"（"Permissions Violation" 是发给客户端的文字），三种都计入（审查决定 1）；
  3. 运行开始时 CP2222 的 probe 判据全部通过：控制程序、cp2.json、agent 二进制和证书的 SHA-256 与 DC 一致，
     NTPSynchronized=yes，到 DC 是一条直连路由，没有残留的 fl2cp unit，内存判据成立；
  4. CP2222 的证据已取回（stopped.json、memory-peak.json）。
  CP2222 的 agent 停止失败另判 teardown 失败（cleanup_complete 为 false）。批次 guard 在整个批次期间同样
  核对路由。

- 内存（审查决定 3）：判据 4 × dc_agent.memory_max_bytes ≤ CP2222 MemAvailable 的 75%。阈值由 profile 的
  dc_agent.memory_max_bytes 算出，不写死在代码里。开批和每次运行开始时都核对，不满足就拒绝。实测（C1）：
  dc_agent.memory_max_bytes = 268,435,456 B，4 × MemoryMax = 1,073,741,824 B；CP2222 MemAvailable =
  3,601,989,632 B，75% = 2,701,492,224 B；判据成立。
  内存峰值（锁定后新增的描述性证据，同 13.21 的审查 C）：DC 上每个角色（含 Sender）和 slice 的内存峰值写入
  memory-peak.json（做法同 13.21）；CP2222 上每个 agent 的 memory.peak 由控制程序在停止前读取，经 collect
  取回（cp2/files/memory-peak.json）。只是证据，不影响 outcome、有效性判据或资源上限。正式运行（400 次）
  没有记录内存，拓扑的内存数据不能回溯到正式运行。

- DC ufw：每个批次由 topology_batch.py 添加三条规则（TCP，eth0，来源 <CP2222>/32，目的 <DC> 端口 4222、9000、
  9001，注释为批次号），批次结束（或 guard 超时、死亡）时由 ExecStopPost 删除；开批前和关批后核对
  /etc/ufw/user.rules 与基线（只有 53808）的 SHA-256 一致；状态既不是"刚添加完"也不是基线时什么都不删，
  交人工处理。CP2222 的 ufw 未改（残留的 9101 规则未动，只记录在拓扑基线）。

- 时钟证据（审查补充要求；记为偏差）：原有的 clock-bound-s2.json（DC、SG）在 2026-11-19T09:00Z 到期，且不含
  CP2222。拓扑使用新的 clock-bound-v1 证据 clock-bound-topology.json，主机为 DC 和 CP2222（两边
  systemd-timesyncd 已同步；不确定度 = max(估算, 正式值 0.25 s)）。两个拓扑 profile 钉住这份证据。
  topology_reconcile 核对证据就是 profile 钉住的那份、主机含 DC 和 CP2222、有效期覆盖整个批次。证据和两份
  系统状态文件的 SHA-256、有效期记录在执行条目中。

- 预算：T01、T02 合并为一个预算类别 cp1-topology（锁定后新增的规则，同 HET 的合并方式），按预登记规则
  ceil(max 完成时间 × 3 / 10) × 10 由 6 个 pilot 计算（topology_reconcile.py budget-proposal；要求 PASS、
  VERIFIED、拓扑有效），写入新的附录 S2-TOPOLOGY-PARAMETERS.json（status locked）。不改
  S2-LOCKED-PARAMETERS.json 和 S2-SUPPLEMENT-PARAMETERS.json。pilot 预算（profile.s2.topology-pilot.json）：
  600 s（审查者 2026-11-10 同意）。预算、提案的 SHA-256 和附录提交记录在执行条目中；附录锁定之前，
  编排程序拒绝拓扑正式运行。

- 批次：t1（pilot 63–68）、t2（第 416–425 行），各为一个拓扑批次（topology_batch.py，批次号 fl2tp…），
  核对由 topology_reconcile.py 负责（规则同正式运行：INCOMPLETE 只在审查者同意时重试；FAIL 是有效数据，
  不重跑）。t1 核对、预算锁定并部署之后才开 t2。批次 ID 与证据的 SHA-256 记录在执行条目中。

- 硬性停止线（审查决定 4）：如果 2026-11-22 之前 pilot 还跑不起来，就停止。T01、T02 在报告中写成"已实现但
  未完成正式运行"，附上设计、代码和审查记录，并撤销 DC 和 CP2222 上的拓扑改动。

- 编排程序：topology_support.py、cp2_agents.py、topology_batch.py、topology_reconcile.py、
  S2-TOPOLOGY-PARAMETERS.json（新文件）；dc_single.py（拓扑类型、Sender 角色、run_topology）、bound_exec.py
  （白名单加 sender）、s2_supplement.py（attempt 父目录、pilot 判断）、s2_support.py（交付清单）、
  s2_check.py（拓扑检查）。dc_single.py 中拓扑类型才执行的部分都在 run_topology 和它的收尾方法里；正式和
  netem 类型的行为不变：118 行 argv 逐字节相同（a619a63e…，与 95aa18c、d0e852f 相同），
  s2_argv_check.Templates 解析的 argv 模板 AST 相同，netem 的 20 项测试通过，104 行真实二进制核对（48e12c3 的 Windows 构建，
  提交 1dae0d6 的代码）PASS 948、REFUSED 14，0 行失败，`S2_ARGV_CHECK PASS`，与 95aa18c 和 netem 各版相同（14 个
  REFUSED 是正式类型仍然拒绝的 X32–X34、T01、T02 和 pilot 42–50）；开跑前 4222、9000、9001 空闲，跑完已释放。
  基于 d0e852f；提交 `1dae0d6ed33f45290066eb86514477edccd332d2`（2026-11-11 09:35 +0800），审查者 2026-11-11 审查通过
  （审查包 `s2-topology-phase2.zip` `77f1823da99e68f88aa7c121db1825d0c975fa31548518a34f9d96e3cd09e1c7`）；
  S2-SHA256SUMS 57422467ce1e17f71bb96ef0afb4c6a600c36e210fdfdda4898e2b11108ae00d；common.py 未改（2dfb252c…）。

- 分析：analysis/supplement/ 的拓扑部分，只用标准库，只读使用冻结的 trustan 指标函数，报告 §7 指标的中位数
  和 IQR；核对每个 run_id 属于 plan 第 416–425 行、analysis_eligible 为真、topology-validity.json 的 effective
  为真，运行在 attempts-topology 下。

- 偏差：时钟证据更新（见上）；pilot 63–68 和预算类别 cp1-topology 为锁定后新增（见"定义"和"预算"）。

### 13.21-T 修订 1：pilot 63 的 harness INCOMPLETE 与 CP2222 控制程序的修复（新批次开批前登记）

- 事件：第一个 t1 拓扑批次 fl2tp20261111T02390132dac4bc（2026-11-11）里，pilot 63（S2-PILOT-cp1-topology-T01-r1）判
  INCOMPLETE（harness），没有产生数据。DC 一侧正常（prepare、TLS NATS、stream、Receiver、Sender 的 gate 都通过；
  CP2222 probe 判据通过；路由前后一致；NATS 违规 0）。CP2222 控制程序 cp2_agents.py 在 start 时用查询 service 的
  属性（MainPID、ExecMainPID、ExecMainStartTimestampMonotonic、ExecMainCode、ExecMainStatus、Result）去检查本次的
  slice 名字，systemd 255（CP2222）和 257（DC）对 slice 都不输出这些属性，于是在建运行目录之前就拒绝了；
  CP2222 上没有启动任何东西。stop 中也有一处同样的写法。运行目录保留在 attempts-topology，不删除；批次照 T7 关闭
  （ufw 回到基线 837422b4…），控制通道照 C6 撤销（authorized_keys 回到 f8381d11…，密钥 shred）。

- 修复：cp2_agents.py 新增 slice_show 和 slice_is_free（照 dc_single.slice_show / slice_is_free，只查询 slice 有的
  属性），start 的 slice 名字检查和 stop 的 slice 收尾改用它们；unit_show 只接受 service 名字。其余调用点
  （identity、两处 service 名字检查、status、stop_unit、stop 中的 guard 和 agent）都查询 service，不受影响。
  测试的假主机改为按 systemd 255/257 的真实 systemctl show 输出（CP2222 和 DC 上采集的夹具）返回属性；修复前的
  控制程序在这组测试上失败（systemctl property missing），修复后通过。只改了 cp2_agents.py（和 S2-SHA256SUMS），
  正式和 netem 路径不变：118 行 argv 逐字节相同（a619a63e…），argv 模板 AST 相同，s2_check 通过；104 行真实
  二进制核对按审查决定不重跑（只改 cp2_agents.py）。
  修复提交 `035a9d1c55edb6b2ef0ab832fbd6eb86587fa4e3`，审查者 2026-11-11 审查通过（审查包 `s2-topology-fix1.zip` `d1b277b3cd104943a385d505599b2b262990e12577cd1b8e50454ef0b7191277`）；
  cp2_agents.py `ccc8a950309c6fb337de26b8659be29a3cc5fff53cd6e1f8fc054e4e61f23f53`；
  S2-SHA256SUMS `b274a09567a30e781edafa25f9585f9ed7e11ce0303b37d1fde40f88b52e8cee`。

- 重试：审查者 2026-11-11 同意在修复后的新 t1 批次中重试 pilot 63（运行目录 S2-PILOT-cp1-topology-T01-r1-retry1，
  --retry-approval "reviewer 2026-11-11 approved retry of pilot 63 after the cp2_agents slice fix"）。预算提案使用重试的
  这次运行。重新部署 DC、SG、CP2222，重做 C5（新密钥）和 C5.4（topology.json 中控制程序的 SHA-256 改变）。

- 记录说明：13.24 和 13.21-T 是在同一个提交 `de7269e` 中提交的（提交说明只写了 13.21-T）。两条的内容与各自审查过的追加文本逐字节相同，追加后锁定记录为 `8cd1a40f22e1ea479dff3073e05a84fe39087750a1755df0883f0a00c504eeb0`。

### 13.25 拓扑批次 t1（pilot 63–68）与 cp1-topology 预算锁定（2026-11-11）

- 批次：修复 1（s2-orchestration 035a9d1，cp2_agents.py ccc8a950…；13.21-T 修订 1）重新部署到 DC、SG、CP2222
  之后，审查者批准（STOP-before-T5-retry-20261111.md，81c1cf86…），开新的 t1 拓扑批次
  fl2tp20261111T0625005317ced0，批次目录 handoff/s2t-t1r（第一次批次的 s2t-t1 作为证据保留）。
  开批回执 batch-start.json bc2fd5820f958c4d8288d43ec322ca535652c78cdb62b8454e04bdb38b7e735e；
  T5 后 ufw 恰好是基线加 3 条（TCP，eth0，来源只有 CP2222 的单个地址，端口 4222、9000、9001），
  before 837422b4c9dcf356323711c24c71273c0e40bcd109c7fd7c0b1ebd0f87e935b6，
  after d2784be8ecd7fc7ae473d7f6c239a9c0476a874e81a22b7f03e870f8efb271c6。
  关批 batch-end.json 9997db562210bc8b637185da99be28e48adde902be24387887097a5da02fa279，
  BOUNDED_GUARD_COMPLETE，ufw OWN_RULES_REMOVED，user.rules 回到 837422b4…。
  这次控制通道的密钥 SHA256:QYBjZVfCEV5QNRlW4E/i2TZD/jd3yUR1tb0FIpC1Ju4，topology.json
  d4c8e96ee593fe80884996f6d879f374a0195c581b9e43e05ade2dc9ebfbe3ba。批次期间没有改动 DC 和 CP2222 的
  其他配置，SG 没有参与。

- 结果：6 个 pilot 都是 PASS，batch map 中都是 VERIFIED，validity effective 都是 True，都不进分析：
  - 63 S2-PILOT-cp1-topology-T01-r1-retry1（重试，--retry-approval 为 13.21-T 修订 1 登记的原文），completion 15.605603 s；
  - 64 S2-PILOT-cp1-topology-T01-r2，15.235096 s；
  - 65 S2-PILOT-cp1-topology-T01-r3，15.022815 s；
  - 66 S2-PILOT-cp1-topology-T02-r1，14.957445 s；
  - 67 S2-PILOT-cp1-topology-T02-r2，15.557415 s；
  - 68 S2-PILOT-cp1-topology-T02-r3，15.771868 s。

  pilot 63 先单独在前台运行并完整核对，之后才在后台运行 64–68：
  - 六项 validity 判据都是 True；NATS 违规 0；CP2222 时钟已同步；路由带 mtu lock 1400；
  - CP2222 证据已取回；三个端口都已释放；CP2222 上没有残留的 fl2cp unit、cgroup 或进程。

  batch map：attempts-topology/batch-map-fl2tp20261111T0625005317ced0.json
  341a1d73f4a040827765ea838dc37eb923794850eea5d405c0a7487cf3ef44b8，status VERIFIED，export_permitted True，
  没有 affected，也没有 pending。第一次批次的 S2-PILOT-cp1-topology-T01-r1（harness INCOMPLETE）属于另一个批次号，
  不在这份 map 里，目录保留。

- 预算：budget-cp1-topology.json 23b10c0d10fd1b0ae238766878ddf08dd41446f52de6fb31d4140c98f059f95f，按预先登记的
  规则 ceil(max completion × 3 / 10) × 10 = ceil(15.771868 × 3 / 10) × 10 = 50 s。T01 和 T02 合为一个类别
  （审查决定 7）。审查者批准原文：
  "reviewer 2026-11-11 approved cp1-topology budget 50 s from pilots 63-68 (proposal 23b10c0d10fd1b0ae238766878ddf08dd41446f52de6fb31d4140c98f059f95f, batch map 341a1d73f4a040827765ea838dc37eb923794850eea5d405c0a7487cf3ef44b8)"

- 附录：用 fill_topology_appendix.py 把这份提案和批准原文写入 S2-TOPOLOGY-PARAMETERS.json：status locked，
  budgets_seconds cp1-topology 50，budget_proposal_sha256 23b10c0d…。工作站上重建的提案与 DC 上的文件逐字节相同。
  - 锁定后的附录：S2-TOPOLOGY-PARAMETERS.json 9bd98c5e2cf5cfa4de10d3026dcdb2641c828cb9e8006b6634ce2c8bc49caf98；
  - 新的 S2-SHA256SUMS：35ca78f087ad809224e8a8f0573e1ce44b53981e42a17a29614fdc34f53e390e，只改了附录那一行
    （原来是 8a780240…）。
  这次提交只包含这两个文件，其他交付成员与 035a9d1 相同。回归：
  - s2_check ALL CHECKS PASSED（779 项）；118 行 argv 逐字节相同（a619a63e…）；argv 模板 AST 相同；
  - 拓扑测试 26、11、12、10、14、22 项全部通过；netem test_supplement 20/20；
  - netem 工具测试只有那一项早已存在的 "fill" 失败，与修复 1 时的输出相同。

  正式拓扑 profile 的 review receipt 原文：
  "reviewer 2026-11-11 approved the formal topology profile for T01/T02 (plan rows 416-425): resources and s2_sut identical to the frozen profile; budget cp1-topology 50 s; clock bound clock-bound-topology.json ca5e1686b64a33f7b27efdc246ec4b7a61794940674fac2ebc6e1d60b893cc41"

- 收尾：
  - T7 见上。
  - C6.1（CP2222）：删除前 authorized_keys 为 82af2c0d0463569d179f46950c6703f31568af68ef040b6c2e5c14542f6949a7，
    删除后回到基线 f8381d11362ee28468b12e085b347485d991509b02b690395baa94c1b26ce9a4（s2-topology lines 0，baseline
    match）。这条命令第一次被误贴到 DC 上执行。命令开头的 SHA 检查（要求 authorized_keys 为 82af2c0d…）没有通过，
    后面的删除和核对都没有执行，DC 和 CP2222 上都没有任何改动；之后在 CP2222 上重新执行，结果如上。
  - C6.2（DC）：probe 被拒绝（Permission denied (publickey)，exit 3），之后私钥 shred；ssh 目录只留下两个公钥和
    known_hosts。

### 13.26 拓扑批次 t2：正式 10 次（plan 第 416–425 行）（2026-11-11）

- 批次：附录锁定（s2-orchestration 4deab0e；13.25）部署到 DC 和 SG 之后，审查者批准
  （STOP-before-T5-t2-20261111.md，b0e4bfdc…），开 t2 拓扑批次 fl2tp20261111T09480603f3ac2d，批次目录 handoff/s2t-t2，
  lifetime 2 h。
  - profile：profile.s2.topology-formal.json 459b919870035e54363d569f18ba32bb92983795a908818fd942744b77ab3ec6
    （approved_for s2_frozen）。与冻结 profile 只差 clock、review_receipt、s2_note_topology，resources 和 s2_sut 相同。
  - plan.csv：4b2773e78d4d03fd8e70dfda40de89714bd6ab2dc803fa243ffb3c0116c0f34d，kind s2-supplement-topology，
    预算 cp1-topology 50 s（锁定的附录）。
  - 控制通道密钥：SHA256:bbeLaraqb60ElWZctz6wzRTmpbXZmDWZR4ihTSEhJ20。
  - topology.json：d4c8e96ee593fe80884996f6d879f374a0195c581b9e43e05ade2dc9ebfbe3ba（不重做；它不记录控制通道的密钥，
    记录的其他内容都没有变）。
  - 开批回执 batch-start.json：bb09fa898e9e72f12b517495e3707ab548710ac6bb176b65b074656b7f944c25。
  - 开批后 ufw：恰好是基线加 3 条（TCP，eth0，来源只有 CP2222 的单个地址，端口 4222、9000、9001）。
    before 837422b4c9dcf356323711c24c71273c0e40bcd109c7fd7c0b1ebd0f87e935b6，
    after d82b5458f1bd1a7e2d91ccfa42543c9c1d23c75b29b9bb8eb69ca3e13d684ae3。
  - 批次期间没有改动 DC 和 CP2222 的其他配置，SG 没有参与。

- 运行：第 416 行先单独在前台运行并完整核对：
  - run.json PASS；topology-validity effective True，六项判据都是 True；
  - NATS 违规 0；CP2222 时钟已同步；路由带 mtu lock 1400；
  - CP2222 证据已取回；三个端口都已释放；CP2222 上没有残留的 fl2cp unit、cgroup 或进程。

  之后由后台驱动按 plan 顺序运行 417–425。dc_single 对 PASS 和 FAIL 都返回 0，对 INCOMPLETE 和 harness 错误返回 20；
  驱动只在退出码非 0 时停下，所以 FAIL 会照常继续运行。驱动以 DRIVER_DONE 结束。

- 结果：10 次都是 PASS，没有 FAIL，没有 INCOMPLETE，也没有重试。batch map 中 10 次都是 VERIFIED，validity effective True，
  analysis_eligible True。每行依次是 plan 行、run_id、completion（秒）、run.json SHA 前缀：
  - 416 S2-T01-normal-dual-trust-adaptive-cp1-topology-r4，15.192205，eb29ed6bf6a09f5d；
  - 417 S2-T01-normal-dual-trust-adaptive-cp1-topology-r2，15.073453，7f2ab0576f5ed4b0；
  - 418 S2-T02-persistent-malicious-dual-trust-adaptive-cp1-topology-r2，15.853282，e6ce63abf4df7292；
  - 419 S2-T01-normal-dual-trust-adaptive-cp1-topology-r5，15.760452，4ec5e5ec1f4f7788；
  - 420 S2-T01-normal-dual-trust-adaptive-cp1-topology-r1，15.19071，babb12121f587f3c；
  - 421 S2-T02-persistent-malicious-dual-trust-adaptive-cp1-topology-r3，15.343015，49683ec8cb0acf26；
  - 422 S2-T02-persistent-malicious-dual-trust-adaptive-cp1-topology-r5，15.39004，6d7b73f34c7b8318；
  - 423 S2-T01-normal-dual-trust-adaptive-cp1-topology-r3，15.229753，e2f96bfb34d103b5；
  - 424 S2-T02-persistent-malicious-dual-trust-adaptive-cp1-topology-r4，15.356256，ec3e1b1a99cef8b5；
  - 425 S2-T02-persistent-malicious-dual-trust-adaptive-cp1-topology-r1，16.11262，4f15b71fcf33e863。

  completion 与预算提案的算法相同（events.jsonl 中第一条 assignment 到 verified final），只作描述，不是分析结果；
  最大值 16.11 s，在 50 s 预算之内。

  batch map：attempts-topology/batch-map-fl2tp20261111T09480603f3ac2d.json
  9a232fd470c49f9ee2e79ca60b4b481978fcb0a3d30a7345fda8d61194593f35，status VERIFIED，export_permitted True，没有 affected，
  也没有 pending。审查者 2026-11-11 确认了这 10 次的数据（T2-RESULTS-20261111.md，e28322ae…）。数据导出和分析由审查者自己做。

- 收尾：
  - T7：batch-end.json 0acdf3504cc7270d4e2802ce6022d6bc67cdde77b0be94c2666a3552f8b05cb8，BOUNDED_GUARD_COMPLETE，
    ufw OWN_RULES_REMOVED。user.rules 回到 837422b4…，只剩 53808；没有监听；没有 fl2tp unit。
  - C6.1（CP2222）：删除前 authorized_keys 为 785395406fbe7d683328aeb9dcc72a81df6367d22118a210cb24b3b5c4ee229f，
    删除后回到基线 f8381d11362ee28468b12e085b347485d991509b02b690395baa94c1b26ce9a4（s2-topology lines 0，baseline match）。
  - C6.2（DC）：probe 被拒绝（Permission denied (publickey)，exit 3），之后私钥 shred；ssh 目录只剩三把公钥和 known_hosts。
  - C7（全部拓扑结束后的一次性收尾：销毁 CP2222 agent 私钥、退役 DC 的 CA，销毁 server 和 coordinator 私钥，
    最后核对 CP2222 的 ufw 和 authorized_keys）在本条目登记时还没有做，做完后另行登记。

### 13.27 拓扑 t2 的描述性分析（审查者执行，不做检验）
- 数据：用户在 DC 上把 `attempts-topology` 中 t2 的 10 个运行目录和 batch map 打包（排除 `*.bin`、`*.key`、`*secret*`）→ `topology-t2-export.tar` `2ec52d4c343bcfa07a3ebde890315cfc5855719acc646622158a760e2c4252e3`，下载到工作站，解到临时目录，只读。
- 选取：batch map `fl2tp20261111T09480603f3ac2d`（`9a232fd4…`）中的 10 次（plan 第 416–425 行），每次都核对了 `VERIFIED`、`analysis_eligible True`，以及 batch map 里的 `raw_run_json_sha256` 与 `run.json` 一致。
- 方法：在工作站的 Linux 环境（Python 3.10.12，`-I -B`）只读调用 s2-analysis 中冻结的 `trustan`（`load_run`、`run_metrics`、`run_extras`、`fault_injections`、`detection`）、13.20 的描述性定义，以及 `supplement/s2_supplement_analysis.per_run`；没有改动任何仓库文件。拓扑运行的 agent 注入日志在 `cp2/files/`，检测率按该目录计算。与 13.19 一样，分析不在 DC 上执行，这是执行环境上的偏离；只用标准库。
- 结果（n = 5，中位数 [Q1, Q3]）：
  - T01（正常，agent 在 CP2222）：5/5 PASS，完成时间 15.19 s [15.19, 15.23]，重传比例 0，lease 超时和 write_failed 都是 0，没有诚实 agent 被隔离。
  - T02（持续恶意，agent 在 CP2222）：5/5 PASS，完成时间 15.39 s [15.36, 15.85]；注入 15 次，检测 15 次，漏检 0，不确定 0；恶意 agent 5/5 被隔离，隔离前安全失败都是 2 次，从第一次安全失败到隔离中位数 0.041 s（0.022–0.078 s），隔离后分派 0 次；诚实 agent 隔离 0；重传比例 0.0117；被影响的块由其他 agent 完成的比例 1。
  - Receiver 的 BLAKE3 块校验 0.12–0.14 s；内存峰值：CP2222 上每个 agent 6.6–8.6 MB，DC 上 Receiver 79–83 MB、coordinator 18–21 MB、NATS 11.6–12.8 MB、slice 117–124 MB。
  - 对照（同场景，agent 与 Receiver 同机，13.23 的 B01）：15.59 s [15.17, 15.70]，重传比例 0.0117，隔离 0.092 s。
- 限制：两台机器在同一个二层网段，不是广域路径；TLS 是与 B01 的额外差异；四个 agent 共用一张客户端证书；n = 5，没有检验。
- 记录：报告 4.8.9（Table 4.18）、附录 A R20、附录 B 第 20 项按此更新。

### 13.28 拓扑 C7：一次性收尾（2026-11-11）
- 前提：t2 的数据已由审查者确认（13.26），描述性分析已登记（13.27）；T7、C6 都已完成。两块命令由审查者核对后交用户执行（DC 那块先执行，CP2222 那块后执行，两块互不依赖）。
- DC：`topology-pki-dc.sh retire-ca` 输出 `PKI_CA_RETIRED (ca.key shredded; no further certificates can be issued)`；随后 shred `server.key` 和 `coordinator.key`，输出 `DC_KEYS_SHREDDED`。之后 `pki/` 下只剩证书、CSR、`ca.srl` 和扩展文件，没有任何私钥。`/etc/ufw/user.rules` 仍为 `837422b4c9dcf356323711c24c71273c0e40bcd109c7fd7c0b1ebd0f87e935b6`。
- CP2222：shred `pki/agent.key`，输出 `AGENT_KEY_SHREDDED`；之后 `pki/` 下只剩 `agent.crt`、`agent.csr`、`ca.crt`。`/etc/ufw/user.rules` 为 C0 记下的基线 `0144c84d7c538eb16de992f562b3b3527bbb2f9994cfc4ba82ecd12f0b06fdb4`（9101 那条照旧，拓扑全程没有改动 CP2222 的 ufw）；`authorized_keys` 为 `f8381d11362ee28468b12e085b347485d991509b02b690395baa94c1b26ce9a4`，`s2-topology lines 0 baseline match`。
- 结果：拓扑的 CA 和全部私钥都已销毁，不能再签发证书，也不能再运行任何拓扑批次。保留：CP2222 的 `/root/capstone-s2-cp2/runs/` 保留到报告完成（证据副本在 DC 各运行目录的 `cp2/` 下）；删除整个 `/root/capstone-s2-cp2/` 之前先交审查者确认。DC 的 MTU 路由和 CP2222 上 11 月 4 日留下的 9101 规则不属于拓扑，没有改动。
