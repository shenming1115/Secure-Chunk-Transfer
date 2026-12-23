# H1 / H2a / H3a 谓词：在现有冒烟数据上的核对

谓词按预注册文档定义（2026-10-08），实现在 `trustan/hypotheses.py`（`h1_integrity_and_isolation`、`h2a_faulted_delta_s_zero_not_quarantined`、`h3a_isolation_and_faulted_delta_s_zero`），配置见 `analysis/hypotheses.json`。只用现有冒烟数据，**没有补跑**；数据中没有的模式或场景标为“无数据”。冒烟数据不是研究数据：单机 loopback，每格 2–47 次，远少于预注册的 20 次，所以“目标达成”一列全部为否。

## 数据

* **A：当前故障计划的数据**（`output-current/`）：`smoke/stage0-smoke-runs.tar.gz`（18 次）与 `diagnostics/shared-network/runs-anchor-onset.tar.gz`（10 次）。
* **B：全部已归档的门槛启动 Linux 冒烟**（`output-all/`）：A，再加上 `runs-window6s.tar.gz`（20 次）、`runs-window6s-batch2.tar.gz`（40 次）、`trigger-runs-window2.5s.tar.gz`（20 次）。这三批用的是旧起点规则，后者的窗口为 2.5 s。H1、H2a 的场景只出现在冒烟矩阵中，所以 A 与 B 的 H1、H2a 结果相同。

## 结果（通过数 / 可判定运行数，Clopper-Pearson 95% 区间）

| 假设 | 场景 | 模式 | A：通过 | A：95% CI | B：通过 | B：95% CI |
|---|---|---|---|---|---|---|
| H1 | persistent-malicious | verification-only | 2/2 | [0.158, 1] | 2/2 | [0.158, 1] |
| H1 | persistent-malicious | verification-driven-fixed | 2/2 | [0.158, 1] | 2/2 | [0.158, 1] |
| H1 | persistent-malicious | dual-trust-adaptive (full) | 2/2 | [0.158, 1] | 2/2 | [0.158, 1] |
| H1 负对照（不计入） | persistent-malicious | performance-only | 无数据 | — | 无数据 | — |
| H2a | temporary-timeout-and-recovery | verification-only | 无数据 | — | 无数据 | — |
| H2a | temporary-timeout-and-recovery | verification-driven-fixed | 2/2 | [0.158, 1] | 2/2 | [0.158, 1] |
| H2a | temporary-timeout-and-recovery | dual-trust-adaptive (full) | 2/2 | [0.158, 1] | 2/2 | [0.158, 1] |
| H3a | shared-network-fault-with-malicious-control | dual-trust-adaptive (full) | **0/7** | [0, 0.410] | **0/47** | [0, 0.0755] |

* **H1**：6 次运行的输出 SHA-256 都等于源文件，恶意 agent 都有 `quarantined` 转移，诚实 agent 都没有被隔离。没有完整性失败，没有无法判定的运行。描述性指标（A，`output-current/results.md` 的 “H1-descriptive”）：从首个分配到最终验证的完成时间中位数，verification-only 0.147 s、fixed 0.156 s、Dual-Trust 0.151 s；从首次安全失败（`hash_mismatch` 拒收）到隔离的时间中位数，verification-only 11.1 ms、fixed 9.7 ms、Dual-Trust 8.8 ms。4 MiB 的冒烟文件很小，这些数值只说明流水线能算出指标。
* **H2a**：4 次运行中，故障 agent 的 ΔS 都为 0，都没有被隔离，所以没有需要追溯的 S 下降证据。三种验证模式的决策轨迹都带有 S（stage0 在所有模式下写同样的候选记录），所以没有出现“ΔS 无法计算”的情况；如果出现，流水线会按原因报告为无法判定，不替换成其他指标。
* **H3a**：按子句拆开：

  | 子句 | A | B |
  |---|---|---|
  | F1 = 1（on-off 恶意 agent 被隔离） | **0/7** | **0/47** |
  | FPR = 0（3 个诚实 agent 都未被隔离） | 7/7 | 47/47 |
  | 两个故障诚实 agent 的 ΔS = 0 | 7/7 | 47/47 |
  | 前提：决策轨迹中出现 `shared_network_degraded` | 7/7 | 47/47 |

## H3a 不成立的原因：Dual-Trust v2 没有隔离 on-off 恶意 agent

* B 中全部 94 次共享网络运行（完整版、消融版各 47 次）里，on-off agent（每 4 个任务篡改 1 个）**一次也没有被隔离**，尽管每次运行它都被拒收 10–25 次（`hash_mismatch`），ReliabilityPenalty 也远高于 6。它只是一直处于 `deprioritized`。
* 原因在冻结的隔离规则：Dual-Trust 的自适应模式只按 `adaptiveQuarantineRequired` 隔离，要求安全证据至少 2 条，**并且** `SecuritySuspicionScore ≥ 0.58`（`internal/scheduler/trust.go:341-352`，默认值见 `config.go:108、111`）；固定罚分阈值不起作用（`scheduler.go:1134-1149`）。on-off agent 的成功上传会拉低可疑度，checkpoint 中它的 `SecuritySuspicionScore` 在 0.442–0.567 之间，始终低于 0.58。
* 这与正式实验一致：`docs/repeat3-confirmation-20260923.md:66-71` 中，“Shared network + on-off attacker” 场景下 Dual-Trust v2 只隔离了 3/20 次，verification-only、fixed 和 repeat3 v3 候选都是 20/20；该文档写明 v2 在这个场景下“recall claim is contradicted”。
* 因此，按预注册的 H3a 谓词，冻结版 Dual-Trust v2 在正式数据中很可能不成立，原因是 F1 子句。FPR 和故障 agent 的 ΔS 子句在全部冒烟运行中都成立。这是结果，不是流水线问题，我没有改动谓词，也没有改动系统。
* 这一点已作为披露 `D2-H3a-expected-F1-failure` 写入 `analysis/hypotheses.json` 与 `analysis/README.md`（冻结前已知、机制、判定标准未改）。repeat3 候选只作为探索性对照报告，见 `../repeat3-control/README.md`。

## 其他

* budget：正式 run.json 必须写入 `budget_seconds`，缺失即为 INCOMPLETE（编排问题）。上面的数据都由生成器写入了 120 s。
* 同一批次中，同一条件、同一重复编号出现多次运行时，`results.md` 会标红列出（“Replicate conflicts”），所有运行都保留；本次两组数据都没有这种情况。
