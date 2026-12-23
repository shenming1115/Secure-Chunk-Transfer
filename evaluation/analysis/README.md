# 预注册分析流水线（analysis/）

分支 `analysis/pipeline`（从 `91402b2` 拉出）。Python 3，只依赖标准库 + numpy / scipy / matplotlib（`requirements.txt`；pandas 在允许范围内但没有用到）。
没有修改任何 Go 代码、信任计算、权重阈值、formal runner 或 `internal/qos`。

```
analysis/
  analyze.py              命令行入口
  hypotheses.json         预注册配置（假设、运行筛选、检验、阈值、bootstrap seed）
  trustan/events.py       读取 events.jsonl（字段名以 stage0 代码为准）
  trustan/runs.py         运行发现、元数据、读取 PASS/FAIL/INCOMPLETE、stage5 历史数据适配器
  trustan/metrics.py      每次运行 / 每个 agent 的指标（严格按定义）
  trustan/quality.py      数据质量：首任务丢失检测；诊断：共享网络判定
  trustan/stats.py        Clopper-Pearson、Mann-Whitney U、Holm、bootstrap、Fisher
  trustan/hypotheses.py   按 hypotheses.json 计算每个假设
  trustan/report.py       CSV / JSON / Markdown / 图
  tests/                  合成数据单元测试（117 个）
  tools/make_stage0_runs.sh  在 Linux 上生成真实 stage0 冒烟运行（写正式格式的 run.json）
  tools/diagnose_lost_delivery.sh, lost_delivery_report.py  带 NATS 跟踪的“任务投递丢失”诊断
  tools/lost_task_logcheck.py  只用日志筛查“目标 agent 从未处理的分配”
  tools/precreate_stream.py    编排侧预先创建 JetStream stream（gate 启动方式用）
  tools/classify_failure.py    FAIL 运行的子原因（编排调用，也可对已有运行目录重新分类）
  diagnostics/lost-delivery/   2 agent 卡死的定位报告、启动方式对比、每次运行的输出、原始跟踪
  diagnostics/shared-network/  共享网络判定的触发率、判定延迟、双故障场景 H3b 结果
  diagnostics/preregistered-predicates/  H1 / H2a / H3a 谓词在现有冒烟数据上的核对
  diagnostics/repeat3-control/  探索性对照 dual-trust-adaptive-repeat3 的启用核对与 5 次冒烟
  diagnostics/h1-exposure/      H1 风险：19/20 的来源与 4 agent、4 MiB 下的暴露余量
  smoke/                  真实数据冒烟：原始运行归档 + 分析输出
```

## 用法

```bash
pip install -r analysis/requirements.txt
python3 analysis/analyze.py RUNS_ROOT -o OUT_DIR            # 默认使用 analysis/hypotheses.json
python3 analysis/analyze.py RUNS_ROOT -c my-prereg.json -o OUT_DIR
python3 analysis/analyze.py STAGE5_ROOT --stage5-historical -o OUT_DIR   # 只用于 stage5 历史数据
cd analysis && python3 -m unittest discover -s tests -t .   # 单元测试
```

`RUNS_ROOT` 下每个包含 `events.jsonl` 或 `run.json` 的目录算一次运行（递归查找；加 `--stage5-historical` 时也包括只有 `result.json` 的目录）。两个目录的 `run_id` 相同（例如同一批数据解压了两次）时，发现阶段直接报错并给出两个路径（`DuplicateRunIdError`，命令行退出码 3），不做任何分析。输出（另有 `confirmatory.csv`：确认性判定）：

| 文件 | 内容 |
|---|---|
| `results.md` / `results.json` | 每个假设的结果、Holm 校正、敏感性分析、INCOMPLETE 清单、首任务丢失（数据质量）、事件与检查点的差异诊断 |
| `runs.csv` | 每次有效运行：outcome、mode、scenario、variant、完成时间、预算、首任务丢失列、共享网络判定列 |
| `agents.csv` | 每次运行 × 每个 agent 的全部指标（含 `candidate_rounds`、`deprioritized_rounds`，以及检查点交叉核对列与 24 条上限标记） |
| `incomplete.csv` | 被排除的 INCOMPLETE 运行及原因 |
| `figures/*.png` | 每个比较一张图、重新纳入时间图、性质假设区间图、探索性罚分余量图 |

### 输入约定

每个运行目录：

* `events.jsonl`：coordinator `-event-log` 的输出（必需）。
* `run.json`（**正式数据必需**，由 Linux 编排写出）：

```json
{"run_id": "…", "outcome": "PASS|FAIL|INCOMPLETE", "incomplete_reason": "teardown_failure: …",
 "mode": "dual-trust-adaptive", "scenario": "temporary-timeout-and-recovery", "variant": "full",
 "repetition": 3, "seed": 24021566, "budget_seconds": 120, "startup": "gate", "transport": "jetstream",
 "ground_truth": {"temporary-agent": "intermittently_unavailable", "normal-agent": "honest"},
 "fault": {"affected_agents": ["temporary-agent"], "start_utc": "…Z", "end_utc": "…Z"}}
```

  * `outcome` 由编排直接给出，流水线**原样读取，不做任何重新分类**；不是这三个值之一（例如 `MANUAL_CHECK`）的运行记为 INCOMPLETE（`harness_failure: invalid outcome`）。
  * `startup`：正式数据必须是 `gate`（2026-10-08 的决定）。门槛启动的步骤是：预先创建 stream（仅 JetStream）→ 启动 agent → 每个 agent 存活且打印出 `listening on targeted=` → 启动 coordinator。禁止用固定 sleep 代替。`startup` 缺失或不是 `gate` 的运行记为 INCOMPLETE（`harness_failure: startup …`，测试框架问题）；stage5 历史数据没有这个字段，不受此规则约束。
  * `budget_seconds`：该运行的时间预算，**必需**；缺失时该运行为 INCOMPLETE（编排问题）。FAIL 运行在 H2b 中以它作为完成时间。`hypotheses.json` 的 `completion_budget_seconds`（120 s）只用于 `--stage5-historical` 读取的 stage5 历史冒烟数据；冒烟生成器总是写入 120 s。**正式预算为每次运行 60 s，并强制执行**：非 `--stage5-historical` 时，`budget_seconds` 不等于 `formal_budget_seconds` 或缺失的运行记为 INCOMPLETE（`evidence_error:budget_mismatch`，编排问题，`results.md` 首行计数）（`formal_budget_seconds`，由编排写入每个 run.json 的 `budget_seconds`）：按预先声明的规则 ceil(最长试运行完成时间 × 3 / 10) × 10，由 6 次验证通过的 Linux 试运行（C03 × 3、C08 × 3；首个分配→final 14.8–18.2 s，coordinator 启动→final 15.6–19.3 s）得出。局限：试运行只覆盖 C03 与 C08。超过预算的运行为 FAIL（`budget_exceeded`），在 H2b 中以预算值计入。120 s 只用于 `--stage5-historical`。
  * `received_matches_source`（以及 `source_sha256`、`received_sha256`）：输出文件 SHA-256 是否等于源文件。H1 的完整性子句依赖它，缺失时该运行的 H1 无法判定（报告为 not evaluable）。
  * `variant`：消融名，与 `config/ablation.<variant>.json` 对应，例如 `no-shared-network-awareness`；完整模型为 `full`。
  * 正式数据中没有 `run.json` 的目录记为 INCOMPLETE（`harness_failure: run.json missing`）。
* 场景名：故障实验和 stage5 启动脚本把该场景写作 `temporary-timeout-recovery`，预注册写作 `temporary-timeout-and-recovery`。两者指同一个场景，`runs.py` 的 `SCENARIO_ALIASES` 把前者映射为后者，没有合并其他场景。
* **stage5 历史数据**（只在 `--stage5-historical` 时启用；`MANUAL_CHECK` 映射也只在这里使用）：没有 `run.json` 的目录走 stage5 适配器，读取 `scripts/run-stage5-live-windows.ps1` 写入的文件：
  * `experiment-profile.json`：`scheduling_mode`、`scenario`、`scheduler_config`、`random_seed`、`experiment_id`、`agent_ground_truth`
  * `result.json`：`result`、`run_index`；`PASS`/`FAIL` 原样采用，`MANUAL_CHECK`（框架无法判定）→ INCOMPLETE
  * 预算：profile 中有 `timeout_seconds` 时使用，否则用 `completion_budget_seconds`
  * `ground-truth.json`：profile 中没有 ground truth 时使用
  * `fault-schedule.json`：故障起点 `actual_start_utc`，终点 = 起点 + `definition.duration_ms`
  * `variant` 从 `scheduler_config` 推导：`config/ablation.X.json` → `X`；`verification-driven-fixed` 模式自带的 `ablation.fixed-threshold.json` 视为 `full`。
* ground truth 标签统一为下划线形式（agent 参数用 `persistently-malicious`，stage5 用 `persistently_malicious`）。诚实：`honest`、`slow_honest`、`intermittently_unavailable`；恶意：`persistently_malicious`、`on_off_malicious`。
* “故障诚实 agent” = `fault.affected_agents` 中的诚实 agent；没有故障计划时，取标签不是 `honest` 的诚实 agent（`slow_honest`、`intermittently_unavailable`）。

### 结果分类

| 分类 | 来源 | 处理 |
|---|---|---|
| PASS / FAIL | 正式数据：`run.json` 的 `outcome`；历史数据：stage5 `result.json` 的 `PASS`/`FAIL`。**被测系统自身的行为一律是 FAIL**，包括 coordinator 的不变量违例；子原因由编排写入 `run.json` 的 `failure_reason`（`budget_exceeded`、`coordinator_invariant_late_redelivery`、`coordinator_invariant_other`、`output_mismatch`、`coordinator_exit_<code>`，见 `tools/classify_failure.py`） | 有效数据，进入所有指标与检验；`results.md` 的 “Failures and retry exhaustion” 一节按场景 × 模式 × 版本报告各子原因的发生率 |
| INCOMPLETE | **只用于测试工具或基础设施本身的问题**（没有门槛启动、端口不通、编排的启动门槛超时等）：`run.json` 显式给出，或 `outcome` 无效，或正式数据缺 `run.json`，或 `startup` 不是 `gate`；`events.jsonl` 缺失、为空、有截断行或缺时间戳（证据写入失败）；`outcome` 为 PASS 但 `events.jsonl` 中没有 `final`（`status == "verified"`）事件（证据错误，原因前缀 `evidence_error:`，`results.md` 首行单独计数）；仅历史数据：`result.json` 缺失或不可解析、stage5 `MANUAL_CHECK` | 排除，但在 `results.md` / `incomplete.csv` 中计数并给出原因 |

## 指标定义与代码出处

字段名均已按 `91402b2` 的代码核对（`cmd/coordinator/main.go`、`internal/scheduler/{scheduler.go,trust.go}`、`internal/metrics/events.go`），并在真实 stage0 运行中验证。

| 指标 | 实现（`trustan/metrics.py`） | 事件与字段 | Go 出处 |
|---|---|---|---|
| 恶意识别 | `identified_malicious`：存在该 agent 的 `agent_state_transition` 且新状态为 `quarantined`，**或**该 agent 的 `quarantine` 事件（两种形式任一即可；首次隔离时刻取两者中较早者） | `agent_state_transition.status` 是新状态（`metrics.to` 同值）；`quarantine.{agent_id,status}` | `main.go:573-577`（`Status: string(transition.To)`），状态名 `trust.go:13-17` |
| ΔS | `delta_s`：`max(0, S₀ − min Sₜ)`，S₀ = 该 agent 第一条候选记录；“ΔS = 0” 按绝对容差 1e-9 判断。候选记录缺少 `security_trust`（或 `operational_reliability`）时**不当作 0**：该 agent 的 ΔS（或最低 O）无法计算，运行报告为 not evaluable / 排除并给出原因（`results.md` “Decision-trace records without S or O”，`agents.csv` 的 `s_missing_records`、`o_missing_records`） | `assignment.metrics.causal_trace.candidates[].{agent_id, security_trust}` | `main.go:930-933`；`trust.go` `CausalDecisionTrace` / `CandidateDecision` |
| 每个 agent 的分配数 | `assignment_count`：按 `assignment.agent_id` 计数 | `assignment.agent_id` | `main.go:933` |
| deprioritized 轮次 | `deprioritized_rounds`：逐个 `assignment` 事件（= 一个分配轮次）重建，统计该 agent 在 `causal_trace.candidates[]` 中 `state == "deprioritized"` 的轮次数；`candidate_rounds` 是它出现在候选列表中的轮次数；运行中没有任何带候选列表的分配事件时为空。**不使用 `agent_state_transition`** | `assignment.metrics.causal_trace.candidates[].{agent_id, state}` | `trust.go` `DecisionTrace`：每次决策对调度器已知的每个 agent（无论是否可选）写一条 `CandidateDecision`，`State: stats.AgentState`（`trust.go:395-436`） |
| 检查点交叉核对 | `checkpoint_deprioritized_entries`（检查点中转入 deprioritized 的条数）、`checkpoint_quarantined`、`checkpoint_capped`（达到 24 条上限）；`source_discrepancy` = 两个来源对“是否曾 deprioritized / 是否曾 quarantined”的判断不一致（轮次与转移条数单位不同，不比较数量） | `checkpoint.json` `state.Agents[id].Transitions[].to` | `trust.go:140-142` |
| 完成时间 | `completion_time_seconds`：**首个 `assignment` 事件**到首个 `final`（`status == "verified"`），coordinator 单机时钟（2026-10-08 的决定：不含启动与就绪等待，包括门槛启动下 coordinator 等下一次心跳的约 1 s）；没有任何分配时为空 | `timestamp` | `main.go:933`（assignment）、`main.go:612-624`（只有在接收方签名状态的最终哈希匹配后才写 `verified`） |
| 重新纳入时间 | `reinclusion`：故障结束 → 该 agent 首个 `result.status == "completed"` 事件；运行结束前没有则截尾 | `result.{agent_id,status,timestamp}` | `main.go:556-572`（`completed` 表示收据已验证） |
| 故障诚实 agent 最低 O | `min_o`：候选记录中 `operational_reliability` 的最小值 | `candidates[].operational_reliability` | 同 ΔS |
| ReliabilityPenalty（探索性） | `max_observed_penalty`：被选中 agent 的 `assignment.metrics.decision.penalty` 与 `quarantine.metrics.penalty` 的最大值；隔离余量 = 6 − 该值 | `decision.penalty`、`quarantine.metrics.penalty` | `main.go:930`（`State.DecisionFor`）、`main.go:580`；阈值 `config.go:93`（`QuarantinePenalty: 6`） |
| 罚分中来自运行事件的占比（探索性） | `operational_penalty_share`：按 stage0 罚分权重重建的罚分点中，timeout（1）、failed（2）、stale（2）所占比例；安全类为 hash/replay/metadata/final hash/invalid receipt（4）、unknown（3）；`write_failed` 不计 | `timeout`、`result.{status,reason}` | `scheduler.go` `markTimeout`、`markStale`、`applyLegacyResult`、`classifyRejection`、`penalty()` |

### 检验（`trustan/stats.py`、`trustan/hypotheses.py`）

| 项 | 实现 |
|---|---|
| H1、H2a、H3a（按预注册文档） | 20/20 型性质判定：成功数 / 可判定运行数，Clopper-Pearson 95% 区间（beta 分位数，单元测试与 `scipy.stats.binomtest(...).proportion_ci("exact")` 对齐）；**不做显著性检验**；`meets_target` = 全部成立、没有无法判定的运行，且运行数等于 `expected_runs`（20）。每种模式**分别判定**；所选运行全部保留，失败不得重跑替换（同一批次中同一条件、同一重复编号出现多次时，`results.md` 标红列出） |
| H1 | 场景 `persistent-malicious`；模式 verification-only、verification-driven-fixed、dual-trust-adaptive（full）各自判定。每次运行须同时满足：(a) 最终完整性通过，即 `received_matches_source` 为真（输出 SHA-256 等于源文件）；(b) agent 级隔离 F1 = 1，按 `quarantined` 状态转移判断：恶意 agent 被隔离，且没有诚实 agent 被隔离。只要有一次完整性失败，该模式的 H1 就不成立（`integrity_failures` 列出这些运行）。`performance-only` 作为负对照单独报告，不计入。描述性指标（`H1-descriptive`）：按模式给出完成时间，以及恶意 agent 从首次安全失败（hash / replay / metadata / final-hash 拒收、无效收据、unknown）到 `quarantined` 转移的耗时 |
| H2a | 场景 `temporary-timeout-and-recovery`；三种验证模式各自判定。谓词：故障 agent 的 ΔS = 0，且从未被隔离。ΔS > 0 时，从 events.jsonl 找出该 agent 的安全证据类别，报告各类别的发生次数（`s_drop_evidence`）。如果某模式的决策轨迹中没有 S，则把该运行报告为“ΔS 无法计算”（not evaluable），不替换成其他指标 |
| H3a | 场景 `shared-network-fault-with-malicious-control`，dual-trust-adaptive（full）。谓词：F1 = 1（on-off 恶意 agent 被隔离），FPR = 0（3 个诚实 agent 都未被隔离），两个故障诚实 agent 的 ΔS 都为 0。前提检查：每次运行确认决策轨迹中出现 `shared_network_degraded`；没有出现的运行仍是有效数据，比例单独报告（`prerequisite_shared_network`）。整体谓词不变，另外**逐条子句**报告 k/n 与 Clopper-Pearson 95% 区间（F1、FPR、故障 agent ΔS、前提；`clauses`） |
| 确认性家族 | H2b（完成时间，Dual-Trust 对 fixed，仅 `temporary-timeout-and-recovery`）、H3b-minO（两个同时故障的诚实 agent 各自最低 O 的**平均值**，按预注册原定义，完整版对消融版 `no-shared-network-awareness`；另外描述性输出先失败 / 后失败 agent 各自的最低 O，不检验）、H3b-deprioritized（两个故障诚实 agent 的 deprioritized 轮次之和，完整版对同一消融版）；H3b 只用 `shared-network-fault-with-malicious-control` 场景：Mann-Whitney U 双侧，**Monte Carlo 置换 p 值**（对中位秩上的 U 置换组标签 100000 次，numpy Generator `seed = 24018566`，p = (极端数 + 1) / (100000 + 1)，极端 = \|U − n₁n₂/2\| ≥ 观测值 − 1e-9；有并列时同样有效；`hypotheses.json` 的 `mwu`）。正态近似在大量并列时偏宽松（例：近似 0.019，精确 0.047），已弃用。Holm 校正 α=0.05，**家族固定为 3 个**：某个比较没有 p 值时按 p = 1 计入并标出（`holm_missing`），家族不缩小；显著性一律严格 `< α` |
| 确认性判定 | 每个确认性比较给出 SUPPORTED / NOT_SUPPORTED，三条同时成立才算 SUPPORTED：(i) Holm 校正 p < 0.05；(ii) 中位数差（a − b）的 95% bootstrap 区间在预测方向上不含 0；(iii) 中位数差在预测方向上达到工程意义阈值（阈值算法不变，等号算达到）。预测方向写在 `hypotheses.json` 的 `predicted_direction`：H2b 按预注册为**双侧** `two_sided`（“Dual-Trust 与 fixed 的完成时间存在差异，方向不预设”）：(ii) 区间不含 0（任一侧），(iii) \|Δ中位数\| ≥ fixed 中位数 × 10%，并报告实际方向（`observed_direction_label`：`a_faster` / `b_faster`）；H3b-minO `a_gt_b`（完整版最低 O 更高），H3b-deprioritized `a_lt_b`（完整版 deprioritized 轮次更少）。任一条无法计算即为不成立。输出：`results.md` “Confirmatory decisions”、`confirmatory.csv`、`results.json` 的 `confirmatory_decisions` |
| 效应量 | 中位数差（a − b）的 95% 百分位 bootstrap 区间，两组各自有放回重抽样 10000 次，`seed = 24018566` |
| 工程意义阈值 | 完成时间：\|Δ中位数\| ≥ fixed 中位数 × 10%；最低 O：\|Δ中位数\| ≥ 0.10；deprioritized 轮次：\|Δ中位数\| ≥ 1（等号成立即算有工程意义） |
| 重新纳入时间 | **H2b 的次要指标**（`H2b-reinclusion`）：单故障场景 `temporary-timeout-and-recovery`，Dual-Trust 对 fixed。截尾时间只描述（重新纳入数、截尾数、未截尾时间的中位数/最小/最大），“重新纳入 vs 截尾”的比例用 Fisher 精确检验（双侧），不进入 Holm 家族。双故障场景的完整版对消融版（`X-reinclusion-shared`，每次运行两个观测值）只作为额外的描述性结果，不检验 |
| 探索性对照 repeat3 | `X-repeat3-shared`：`dual-trust-adaptive-repeat3`（候选策略，冻结配置 `config/scheduler.repeat3-candidate.json`）在 `shared-network-fault-with-malicious-control` 上跑 20 次，与 dual-trust-adaptive（full）并列。**只做描述**：on-off agent 被隔离的比例、诚实 agent 被误隔离数、完成时间、首次安全失败到隔离的耗时（另列恶意 agent 分到的任务数）。不进入 Holm 家族，不做任何确认性判定，也不替代 H3a |
| 探索性 | fixed 与 verification-only 下诚实 agent 的最大可观测罚分、隔离余量、运行事件占比；只描述，不检验 |
| H2b 中的 FAIL 运行 | FAIL = 未在预算内完成，以预算上限作为完成时间计入（视为最差），MWU 与 bootstrap 都使用这个值（`"fail_value": "budget"`）。图中以空心点标出，`results.md` 给出各组按预算计入的个数 |
| 敏感性分析 | H2b：(1) 排除 FAIL 运行（`exclude_fail`），(2) 排除发生首任务丢失的运行（`exclude_first_task_lost`）；H3b-minO、H3b-deprioritized：(1) 排除发生首任务丢失的运行，(2) 排除 FAIL 运行（主分析中 H3b 的信任指标照常从决策轨迹计算，FAIL 运行也计入）。各自重做同样的 MWU、bootstrap 和工程阈值判断，单独列在 `results.md` 的 “Sensitivity analyses” 一节（含各组移除的运行数），报告未校正 p，**不进入 Holm 家族** |

## 代码与规格的差异（以代码为准）

1. **`agent_state_transition` 事件不完整，因此 deprioritized 不再用它计数。** stage0 只在应用一个结果之后写出状态转移事件（`main.go:573-577`）。由租约超时引起的转移（`State.DueTasks` → `markTimeout` → `deprioritized`）和隔离到期后的 `probation` 都不会写入事件。按 2026-10-08 的决定，deprioritized 指标改为从每个分配事件的候选状态逐轮重建（`deprioritized_rounds`），这样超时引起的降级只要持续到下一次分配就能看到。剩余的局限是：候选状态只在分配决策时采样，两次分配之间出现又消失的 deprioritized，以及最后一次分配之后的状态，仍然观测不到。恶意识别（H1）仍按规格使用转移事件：安全证据引起的隔离发生在应用结果时，事件里有记录。
2. **检查点转移历史有上限**：每个 agent 只保留最近 `2 × evidence_window_size`（默认 24）条（`trust.go:140-142`）。达到上限时 `checkpoint_capped = True`，此时检查点中的条数只是下界。检查点只用于交叉核对，不进入任何检验。
3. **ReliabilityPenalty 没有专门的事件**，只能在被选中 agent 的 `decision.penalty` 和 `quarantine` 事件中采样到；它还会随时间衰减（`penalty_decay_seconds`）。因此“最大可观测罚分”是采样值，不是完整轨迹。运行事件占比是按配置的罚分权重从事件重建的，不考虑衰减。
4. **S/O 只在分配决策时被记录**（候选列表）。两次分配之间的值观测不到，最后一次分配之后的变化也观测不到。ΔS 与最低 O 都是在这些记录上计算的，这与规格一致，但意味着两次分配之间短暂出现的极值可能被漏掉。
5. **S₀** 取该 agent 的第一条候选记录。新会话中它等于 `initial_security_trust`（默认 1.0）；续传会话中是续传时的值。
6. **时钟**：完成时间只用 coordinator 事件时间戳。重新纳入时间的故障结束时刻来自启动脚本（stage5 的 `actual_start_utc` + 持续时间），与 coordinator 在同一台机器上，依赖同一个系统时钟。

## 数据质量列：首任务丢失（`trustan/quality.py`）

不是预注册指标，而是每次运行的数据质量标记。原因见 `diagnostics/lost-delivery/README.md`：agent 先发出心跳，再创建 `DeliverNew` 消费者，所以它的第一条定向任务可能永远不会被 JetStream 投递。

| 列（`runs.csv`） | 含义 |
|---|---|
| `first_task_lost` | 是否有任何 agent 的**第一条定向分配**（该 agent_id 的第一个 `assignment` 事件）丢失 |
| `first_task_lost_agents` | 发生丢失的 agent（分号分隔） |
| `first_task_lost_wait_seconds` | 丢失任务从分配到租约超时的时间（≈ 一个租约，多个丢失时取最长） |
| `first_task_extra_delay_seconds` | 对完成时间的估计影响：丢失分块首次完成的时刻，比其他所有分块中最晚首次完成的时刻晚多少（下限 0）；运行没有完成验证时为空 |
| `first_task_loss_source` | `agent_log`：每个被分配的 agent 都有 `agent-<id>.log`，“丢失” = 该 agent 从未记录 `processing chunk=N attempt=M`（这行在故障注入丢弃之前打印，`cmd/agent/main.go:251` 对 `:263`，所以注入的丢弃不会被误判）；`events`：没有完整 agent 日志时，“丢失” = 同一 agent、分块、尝试有 `timeout` 事件，且该 agent 没有对它发出任何 `result`。后者无法区分“没收到”和“收到后丢弃”，是较弱的信号 |

`results.md` 有一节 “Data quality: first-task loss” 列出受影响的运行；`results.json` 的 `data_quality` 给出每次运行的明细。在 60 次带 NATS 跟踪的运行上，两种来源的判断都与跟踪事实 60/60 一致。

**预注册规则**（`hypotheses.json` 的 `data_quality.first_task_lost = "include"`）：发生首任务丢失的运行**照常计入**所有分析，PASS/FAIL 不变；H2b、H3b-minO 和 H3b-deprioritized 额外输出一份排除这些运行的敏感性分析（`exclude_first_task_lost`），不进入 Holm 家族。在门槛启动下预计不会出现首任务丢失（见诊断报告），这一列和敏感性分析用来核实这一点。

## 故障计划与操纵检查（`hypotheses.json` 的 `fault_schedule`）

| 项 | 规则 |
|---|---|
| 锚点 | 编排时钟上**紧接在启动第一个 agent 进程之前**取的时刻：此时各服务端口已可连接，JetStream stream 已预先创建。这与 Windows runner 取锚点的位置相同（`scripts/run-stage5-live-windows.ps1:1250-1253`，紧接在启动 agent 之前取 `UtcNow`）。agent 的故障窗口是启动参数（`cmd/agent/main.go:60-62`），所以不改 Go 代码就不能用更晚的时刻（门槛通过、coordinator 启动）作锚点。记录在 run.json 的 `fault.anchor_utc`（`fault.anchor = "before_first_agent_launch"`），同时记录 `gate_passed_utc` 与 `coordinator_started_utc` |
| 起点 | 锚点 + 1500 ms（与 `scripts/fault-schedule.ps1:10` 相同），记录在 `fault.onset_ms`、`fault.start_utc` |
| 长度 | `shared-network-fault-with-malicious-control`：**6000 + 200 × (seed mod 3) ms**；其他故障场景：2500 + 200 × (seed mod 3) ms（与 Windows runner 相同）。记录在 `fault.duration_ms`、`fault.duration_rule` |
| 设计规则 | 共享网络场景的窗口不短于 3 个租约周期（3 × 2 s）。流水线按 run.json 的窗口逐次核对，较短的窗口视为故障计划错误，在 `results.md` 中标红 |
| 操纵检查 | **只看消融版**（`no-shared-network-awareness`，共享网络场景）：报告每个故障 agent 都至少有 3 次窗口内超时的运行比例。3 次超时按全额扣减后，O 从 1.0 降到 0.5，低于 `operational_deprioritize_below = 0.55`。低于 100% 时在 `results.md` 中标红，需要在报告里解释，但**不排除任何运行** |
| 完整模型 | 窗口内超时次数**只做描述性输出**（按先失败 / 后失败分列；`runs.csv` 的 `window_timeouts_below_3`），不进入任何排除逻辑。判定触发后，后失败的 agent 被少分配任务，这本身就是被检验的机制，按它排除会产生偏差 |

“窗口内超时” = 该 agent 在故障窗口内被分配到的任务发生的租约超时（`timeout` 事件按 agent、分块、尝试与 `assignment` 事件匹配，分配时刻落在 [窗口开始, 窗口结束]）。租约在窗口关闭后才到期的也算（`trustan/metrics.py` `window_timeouts`）。

门槛启动下的实测（共享网络场景）：锚点后约 0.1 s 门槛通过、coordinator 启动；约 1.0 s 时出现首个分配（coordinator 要等下一次 1 s 心跳）；窗口在锚点后 1.5 s 打开，即首个分配后约 0.5 s。Windows runner 中，agent 启动后固定 sleep 1 s 再启动 coordinator，窗口大约在 coordinator 启动后 0.5 s 打开，两者相近。

### 预注册偏差 D1：共享网络场景的窗口长度

* **偏差**：Linux 正式编排和冒烟生成器在共享网络场景中使用 6000 + 200 × (seed mod 3) ms 的窗口，而不是 Windows runner 的 2500 + 200 × (seed mod 3) ms。`scripts/fault-schedule.ps1` 属于冻结的 Windows runner，没有修改；其他故障场景的窗口与起点规则都不变。
* **理由**（机制推导）：没有共享网络感知时，故障 agent 至少要经历 3 次租约超时（每次按全额扣 1/6），才能降到 0.55 的 deprioritized 门限以下；租约为 2 s，所以窗口至少要覆盖 3 个租约周期。2.5–2.9 s 的窗口在冒烟中每个故障 agent 只产生约 2 次超时。
* **时间与知情程度**：这个参数是在 Linux 冒烟之后、预注册锁版（2026-10-11）与任何正式数据之前确定的。冒烟时已经看到了效应的方向（完整模型的最低 O 更高、没有 deprioritized 轮次；消融版 O 接近 0，deprioritized 轮次很多），所以这个选择不是在不知道结果的情况下做出的。报告中应如实说明。
* 记录在 `hypotheses.json` 的 `preregistration_deviations`（`D1-shared-network-window`）。

### 预注册偏差 D3：统一的 64 MiB 文件（`D3-uniform-64MiB-file`）

* **偏差**：所有场景使用同一个公开的 64 MiB 测试文件（AES-256-CTR 对全零加密得到的密钥流，key 000102…1f，IV 000102…0f，SHA-256 `4926336c9b04cfb2123acf02fff6d5f3156896b19c2f031ee63ed3627d26f92b`），256 KiB 分块，manifest v2，而不是 Windows 实验的文件大小。
* **理由**：原来的小文件下，persistent-malicious 场景的暴露余量只有约 60 ms（Windows 文档中 H1 有 19/20 次未识别），需要更长的传输让信任机制在运行内起作用。
* **时间**：在采集任何正式数据之前决定。

### 披露 D2：H3a 的 F1 子句预期不成立（`D2-H3a-expected-F1-failure`）

这不是偏差，判定标准没有任何改动；记录在 `hypotheses.json` 的 `preregistration_deviations` 中，类型为 disclosure。

1. **冻结前已知**：冻结前已经知道，冻结版 dual-trust-adaptive（Dual-Trust v2）的 H3a F1 子句（on-off 恶意 agent 被隔离）很可能不成立。`docs/repeat3-confirmation-20260923.md:66-71` 中，共享网络 + on-off 攻击者场景下 v2 只隔离了 3/20 次；Linux 冒烟中为 0/47（`diagnostics/preregistered-predicates/README.md`）。
2. **机制**：`internal/scheduler/trust.go:341-352`（`adaptiveQuarantineRequired`）只在安全证据至少 2 条**并且** `SecuritySuspicionScore ≥ 0.58` 时隔离。on-off agent（每 4 个任务篡改 1 个）的成功上传会拉低可疑度，冒烟检查点中实测为 0.44–0.57，始终低于 0.58。
3. **判定标准未改**：H3a 的谓词与判定标准按预注册原文执行，按子句报告（F1、FPR、故障 agent ΔS、`shared_network_degraded` 前提）。repeat3 候选只作为探索性对照 `X-repeat3-shared` 报告，不参与 H3a 的判定。

## 诊断列：共享网络判定（`trustan/quality.py`）

| 列（`runs.csv`） | 含义 |
|---|---|
| `shared_network_degraded` | 运行中是否至少有一个 assignment 事件的 `causal_trace.shared_network_degraded == true`（该决策时刻调度器的 `SharedNetworkDegraded`，`trust.go:98`）；没有任何决策轨迹时为空 |
| `shared_network_degraded_rounds` | 处于降级状态的分配轮次数 |
| `shared_network_first_degraded_seconds` | 首个降级轮次距首个分配的时间 |
| `checkpoint_correlated_detections` | 交叉核对：最终检查点的 `CorrelatedDegradationDetections` |

`results.md` 的 “Shared-network detection” 一节按场景 × 模式 × 版本给出触发次数 / 运行数，以及与检查点不一致的运行数。`runs.csv` 另有 `shared_network_detection_delay_seconds`（判定延迟，见下文“讨论”）。核对结果见 `diagnostics/shared-network/README.md`：6 s 窗口下完整模型 32/32 次触发，消融版 0/32 次触发，与检查点 0 次不一致。

## 真实数据冒烟

仓库中没有本地历史运行的 `events.jsonl`（`results/` 未入库），所以用 `tools/make_stage0_runs.sh` 在 Linux 上以 stage0 二进制生成真实运行。这些运行只用于验证流水线，**不是研究数据**（单机、loopback、n=2，双故障批次 n=5–20）。

* 当前数据：`smoke/stage0-smoke-runs.tar.gz`，18 次运行，按当前故障计划生成（门槛启动，JetStream，起点 = 锚点 + 1500 ms；共享网络场景窗口 6000 + 200 × (seed mod 3) ms，单故障场景 2500 + 200 × (seed mod 3) ms）。包括：normal / persistent-malicious / temporary-timeout-and-recovery（4 agent）× dual-trust-adaptive / verification-driven-fixed（使用 `config/ablation.fixed-threshold.json`）；shared-network-fault-with-malicious-control × dual-trust-adaptive 的完整版与 `no-shared-network-awareness` 消融版；verification-only。各 2 次。两个故障场景用 64 MiB 文件，所有 agent 加 `-slow 300ms`（冒烟专用）。冒烟运行的 `budget_seconds` 是 120 s，而正式数据强制要求 `formal_budget_seconds`（60 s），所以用默认配置重跑时 18 次都会是 INCOMPLETE（`evidence_error:budget_mismatch`）。提交的 `smoke/output/` 就是用一份把 `formal_budget_seconds` 改为 120 的配置（`-c`）生成的，用同样的配置可以复现。
* 输出：`smoke/output/`。18/18 PASS，首任务丢失 0/18，设计规则 4/4 次符合，消融版操纵检查 2/2（100%）。
* 共享网络场景的批次（`diagnostics/shared-network/`）：
  * `runs-anchor-onset.tar.gz`（完整版、消融版各 5 次，**当前故障计划**，`output-anchor-onset/`）；
  * `runs-window6s.tar.gz`（各 10 次）、`runs-window6s-batch2.tar.gz`（各 20 次）：6 s 窗口，但起点用的是旧规则“agent 启动后 3 s”；
  * `trigger-runs-window2.5s.tar.gz`：2.5 s 窗口、旧起点。
* 探索性对照 repeat3（`diagnostics/repeat3-control/`）：启用核对与 5 次冒烟，见下文“完成情况”第七批。
* H1 暴露余量（`diagnostics/h1-exposure/`）：persistent-malicious 补足到 4 个 agent、4 MiB，每种模式 10 次。
* 旧数据：`smoke/stage0-smoke-runs-v1-stage5-format.tar.gz`（stage5 格式元数据），只能用 `--stage5-historical` 读取。

**当前故障计划下的共享网络场景（完整版、消融版各 5 次，`output-anchor-onset/`）：**

| 指标 | 完整模型 | 消融 `no-shared-network-awareness` | MWU p（Holm） |
|---|---|---|---|
| H3b-minO（两个故障 agent 最低 O 的平均） | 中位数 0.783 | 中位数 ≈ 0 | 0.0073（0.015） |
| H3b-deprioritized（两个故障 agent 的轮次之和） | 5 次全部为 0 | 90–110，中位数 105 | 0.0073（0.015） |
| 先失败 / 后失败 agent 的最低 O（描述性） | 0.633 / 0.933 | ≈ 0 / ≈ 0 | — |
| 共享网络判定触发 | 5/5 | 0/5 | — |
| 每个故障 agent 的窗口内超时 | 先失败 3–4 次，后失败 2–4 次（描述性；4/5 次有 agent < 3） | **5/5 次运行两个 agent 都是 6 次（操纵检查 100%）** | — |
| 窗口相对首个分配的位置 | +0.47–0.48 s | +0.47–0.48 s | — |

10 次全部 PASS，没有首任务丢失，也没有 FAIL。旧起点规则下的 64 次运行（每个版本 32 次）结论相同：H3b-minO 0.800 对 ≈ 0，deprioritized 0 对 114（中位数），见 `diagnostics/shared-network/README.md`。

冒烟中发现的 stage0 行为（只记录，未修改代码）：

* 2 agent 卡死：见 `diagnostics/lost-delivery/README.md`。门槛启动下没有再出现。
* coordinator 不变量违例（`coordinator_invariant_late_redelivery`）：故障窗口较长时，一个分块可能用完 3 次尝试而被标为 `failed`；JetStream 重投的副本在窗口结束后被接收方接受，coordinator 却把这个迟到结果当作 stale 忽略，最终报 255/256 而退出。这是状态记录不一致，不是完整性问题：被接受分块的 BLAKE3 与 manifest 一致，整文件 BLAKE3 与 manifest 一致，有记录的实例中输出 SHA-256 等于源文件。6 s 窗口下完整模型 1/32、消融版 1/32；两个版本各自也只有这 1 次用完重试。问题说明与复现路径见 `docs/stage0-invariant-late-redelivery.md`；修复安排在 11/14 正式数据之后，作为附带分支。
* 旧数据中，fixed 与 no-operational-trust 下故障诚实 agent 的罚分达到 6（余量 0），却没有被隔离：stage0 只有安全证据路径会调用 `quarantineIfRequired`。

## 讨论：共享网络感知是被动机制

* 共享网络感知只有在**第二个**agent 失败之后才会触发：5 s 窗口内至少 2 个 agent 失败，且失败比例 ≥ 0.5（`internal/scheduler/trust.go:279-325`）。因此**先失败的 agent 必然承受全额扣减**。完整模型中，它的最低 O 仍降到 0.600–0.867；后失败的 agent 只按 0.2 的比例扣减，并进入 2 s 冷却期，最低 O 为 0.733–0.933。
* **判定延迟**（第二个失败的故障 agent 首次窗口内超时 → 决策轨迹中首个 `shared_network_degraded=true`；轨迹只在分配时采样，所以是上界）：完整模型 10 次运行的分布为 0.006, 0.006, 0.006, 0.008, 0.012, 0.016, 0.084, 0.290, 0.295, 0.991 s，中位数 0.014 s；冒烟中的 2 次为 0.292、0.293 s。多数情况下，第二个失败之后的下一次分配就已经处于降级状态。
* 由此可见，“取两个 agent 中较低值”会结构性地屏蔽差异：上一批 2.5 s 窗口中，两个版本按较低值都是 0.667。按预注册原定义取平均值，并单独描述先失败 / 后失败的 agent，才能把机制的作用（保护后失败者）与它无法覆盖的部分（先失败者）分开。
* 受保护的后失败者在完整模型中暴露更少（冷却期内不再被分配）。旧起点规则下，完整模型 32 次中有 17 次至少一个 agent 不足 3 次窗口内超时，当前故障计划下 5 次中有 4 次，都是后失败者只有 2 次。这是机制本身的效果，不是故障注入不足，所以这个数只做描述，不用于排除运行。操纵检查只看消融版：旧规则下 32/32、当前计划下 5/5 次运行的每个故障 agent 都有 6 次。

## 威胁效度

1. **启动竞态（首任务丢失）。** 根因与证据见 `diagnostics/lost-delivery/README.md`。门槛启动现在是正式数据的强制要求（非门槛启动的 run.json → INCOMPLETE）。门槛启动下，所有冒烟和诊断批次中都没有出现首任务丢失；数据质量列与敏感性分析用来核实这一点。
2. **完成时间的起点**：从首个 assignment 算起，不含启动与就绪等待。
3. **故障计划的预注册偏差（D1）**：共享网络场景的窗口（6000 + 200 × (seed mod 3) ms）与冻结的 Windows runner（2500 + 200 × (seed mod 3) ms）不同，是在冒烟之后、预注册锁版（2026-10-11）与任何正式数据之前、已经看到效应方向时确定的（见“故障计划与操纵检查”）。理由是机制推导，但结果解释时必须说明这一点。操纵检查只看消融版；完整模型的超时次数只做描述，不排除任何运行。
4. **更长的窗口会引入 coordinator 边界情况**（`coordinator_invariant_late_redelivery`，6 s 窗口下每个版本约 1/32）：按 FAIL 计入，不藏为 INCOMPLETE。它对 H2b 的影响（按预算计入）可以从“排除 FAIL”的敏感性分析看出；H3b 的信任指标不受影响（照常从轨迹计算），另做排除 FAIL 的敏感性分析。冒烟数据中，两种处理下 H3b 的结论相同。
5. **候选状态只在分配时采样**（差异 1、4）：deprioritized 轮次、最低 O、共享网络判定和判定延迟都是采样值；检查点计数器用于核对判定（38/38 次一致）。
6. **冒烟参数**：`-slow 300ms`、64 MiB、单机 loopback，与正式实验不同；效应大小不能外推。
7. **H3a 的 F1 子句**：在全部 94 次共享网络冒烟运行中，冻结的 Dual-Trust v2（自适应隔离要求 `SecuritySuspicionScore ≥ 0.58`）都没有隔离每 4 个任务篡改 1 个的 on-off agent；它的可疑度为 0.442–0.567。正式 Windows 实验中也只有 3/20（`docs/repeat3-confirmation-20260923.md:66-71`）。H3a 在正式数据中很可能因 F1 不成立。冻结前已知，见披露 D2；判定标准未改。
8. **H1 的暴露不足**：`docs/repeat3-confirmation-20260923.md:70-72、120-126` 中 persistent-malicious 各模式的 19/20，来自 4 MiB 短传输下恶意 agent 只分到 0 或 1 个任务（v2 的那次只有 1 次拒收，达不到两条证据的门限）。Linux 门槛启动下 4 agent、4 MiB 为 30/30，但余量只有约 60 ms（恶意 agent 的首个任务最晚在首个分配后 58 ms 到达，最短一次传输 122 ms），所以正式 Linux 若仍用 4 MiB，有可能重现；文件越大，风险越小。按预注册谓词，这样的运行判为不成立，判定标准不变；`H1-descriptive` 给出恶意 agent 分到的任务数，便于在报告中区分“没有暴露”和“暴露后未隔离”。详见 `diagnostics/h1-exposure/README.md`。

## 完成情况

* 第一批决定 1–5 与追加分析（卡死根因、门槛日志行、启动方式对比、首任务丢失列）：见前几轮提交与 `diagnostics/lost-delivery/`。
* 第二批决定：门槛启动（生成器）与从首个 assignment 计时；H3b 排除首任务丢失的敏感性分析；H3b 只用双故障场景，触发率核对。
* 第三批决定：
  1. H3b-minO = 两个故障 agent 各自最低 O 的平均值；先失败 / 后失败 agent 的最低 O 作为描述性输出（`results.md`、`results.json` 的 `fail_order_min_o`，`agents.csv` 的 `fail_order`），不检验。
  2. 故障强度规则（已被第五批决定取代：现在是设计规则加只看消融版的操纵检查，列名改为 `window_timeouts_below_3`）；`runs.csv` 输出每个故障 agent 的窗口内超时次数（`fault_window_timeouts`）。
  3. 重新纳入时间恢复为 H2b 的次要指标（`H2b-reinclusion`，单故障场景，Dual-Trust 对 fixed，Fisher 比例检验，不进入 Holm 家族）；双故障场景版本保留为描述性结果（`X-reinclusion-shared`）。
  4. run.json 的 `startup` 缺失或不是 `gate` → INCOMPLETE（测试框架问题）。
  5. 讨论一节：被动机制与判定延迟分布（`runs.csv` 的 `shared_network_detection_delay_seconds`，`results.md` 的共享网络判定表）。
  * 用新窗口重新生成了双故障场景（完整版、消融版各 10 次）和整个冒烟矩阵。
* 第四批决定：
  * INCOMPLETE 只用于测试工具或基础设施问题；coordinator 的不变量违例是冻结版系统的行为，按 FAIL 计入。编排用 `tools/classify_failure.py` 识别子原因 `coordinator_invariant_late_redelivery`（判据：不变量行 + 某个分块在 checkpoint 中为 failed、在接收方 ledger 中已接受、有过被忽略的迟到结果），流水线按版本报告各子原因的发生率。
  * H3b 的信任指标照常从轨迹计算（FAIL 也计入），另加排除 FAIL 运行的敏感性分析，不进入 Holm 家族。
  * 完整性核对：被接受分块的 BLAKE3 与 manifest 一致；整文件 BLAKE3 与 manifest 一致；生成器现在为每次运行记录源文件与输出文件的 SHA-256（`received_matches_source`），40/40 一致，包括一次该类 FAIL。
  * 6 s 窗口、`-max-attempts 3` 下“分块用完重试”的次数：完整模型 32 次运行中 1 次（1 个分块），消融版 32 次中 1 次（1 个分块），两次都以本问题收场。
  * 问题说明：`docs/stage0-invariant-late-redelivery.md`（复现路径仿照 `docs/stage0-ledger-bound.md`）。没有修改 Go 代码；修复安排在 11/14 正式数据之后，作为附带分支（第 6 节三条：统一完成判断口径；以接收方 ledger 已验证记录对账；最后一次超时写为 failed）。
* 第五批决定：
  * 故障窗口：`scripts/fault-schedule.ps1` 不改；Linux 编排与冒烟生成器在共享网络场景使用 6000 + 200 × (seed mod 3) ms，其他场景维持 2500 + 200 × (seed mod 3) ms；起点 = 锚点 + 1500 ms，锚点 = 紧接在启动第一个 agent 之前（与 Windows runner 相同的位置），记录在 run.json。写明为预注册偏差 D1（`hypotheses.json` 的 `preregistration_deviations`）。
  * 故障强度：改为设计规则（共享网络窗口 ≥ 3 个租约周期）加操纵检查（只看消融版，报告比例，低于 100% 标红解释，不排除）；完整模型的超时次数只做描述性输出，`runs.csv` 的列改名为 `window_timeouts_below_3`，不进入任何排除逻辑。
  * FAIL 子原因维持不变。
  * 按新起点重跑共享网络场景（各 5 次）与整个冒烟矩阵：消融版操纵检查 5/5、2/2，均为 100%。
* 第六批决定（H1、H2a、H3a 按预注册文档，不再是我的解读）：
  * H1：persistent-malicious；verification-only、fixed、dual-trust-adaptive（full）三种模式各自判定；完整性（输出 SHA-256 = 源文件）加隔离 F1 = 1；完整性失败的运行保留，不得重跑替换；performance-only 作为负对照单独报告；描述性指标为完成时间与首次安全失败到隔离的耗时。
  * H2a：temporary-timeout-and-recovery；三种模式各自判定；故障 agent ΔS = 0 且从未被隔离；ΔS > 0 时报告引起下降的安全证据类别；轨迹中没有 S 时报告“ΔS 无法计算”。
  * H3a：shared-network-fault-with-malicious-control，dual-trust-adaptive（full）；F1 = 1、FPR = 0、两个故障 agent ΔS = 0；`shared_network_degraded` 前提检查单独报告。
  * budget：run.json 必须写 `budget_seconds`，否则 INCOMPLETE；120 s 默认值只用于历史冒烟数据。
  * 在现有冒烟数据上的核对：`diagnostics/preregistered-predicates/README.md`。H1 三种模式各 2/2，H2a fixed、Dual-Trust 各 2/2，verification-only 的 H2a 与 performance-only 负对照无数据；**H3a 0/7（当前故障计划）、0/47（全部归档数据），原因是 F1 子句：Dual-Trust v2 从未隔离 on-off 恶意 agent**，FPR 与 ΔS 子句全部成立，前提 47/47 触发。
* 第七批决定：
  * H3a 维持原文（选项 A），谓词与判定标准不变，按子句报告。
  * 新增披露 `D2-H3a-expected-F1-failure`（`hypotheses.json` 与本文“披露 D2”一节）。
  * 探索性对照 `X-repeat3-shared`（`kind: descriptive_by_mode`）：`dual-trust-adaptive-repeat3` 在共享网络场景跑 20 次，只描述，不进入 Holm。启用核对：该模式在 `91402b2` 中已存在（`cmd/coordinator/main.go:42、99、847-848`），但 `internal/scheduler/scheduler.go:253-254` 要求带版本的 repeat3 配置；冻结版中已有 `config/scheduler.repeat3-candidate.json`（正式矩阵 `scripts/run-formal-matrix.ps1:45` 也这样配对），所以只需 `-mode dual-trust-adaptive-repeat3 -scheduler-config config/scheduler.repeat3-candidate.json`，**除这个已有配置文件外不需要任何改动**；loaded-config digest `b44f5c85…292b` 与 repeat3 文档一致。冒烟 5 次：5/5 PASS，on-off agent 5/5 被隔离（`authenticated_repeated_security_failures`，第 3 次拒收后），诚实 agent 0 次被误隔离，完成时间中位数 25.1 s，首次安全失败 → 隔离中位数 2.04 s。20 次对照留待正式数据。
  * H1 风险：见威胁效度 8 与 `diagnostics/h1-exposure/README.md`。只报告，判定标准未改。
  * 生成器新增选项：`ONLY_MODES`（只跑指定模式）、`EXTRA_REPEAT3=1`（在共享网络场景加 repeat3 对照）、`PM_AGENTS=2|4`（persistent-malicious 的 agent 数，4 时按 Windows runner 补 `healthy-extra-2/3`）、`PM_MIB`（persistent-malicious 文件大小，默认 4）。注意：冒烟矩阵的 persistent-malicious 默认仍是 2 个 agent，正式矩阵是 4 个。
* 117 个合成数据单元测试全部通过。本分支上的流水线测试按新规格做了更新，不涉及仓库原有的 Go 测试。没有修改任何 Go 代码，也没有改动 main。

## 已知局限

* 只解析事件、不校验审计链 MAC（`audit_mac` 需要私有密钥）；请先用 `cmd/analyze -require-event-chain -require-audit-mac` 校验，再把通过的运行交给本流水线。
* 不支持 provenance 策略特有的事件（`result_provenance` 等）；这些运行仍能分析，但不使用这些附加字段。
* 多 receiver（`feature/multi-receiver`）的事件带 `metrics.receiver_id`；本流水线按 stage0 单接收方设计，没有按 lane 分组。
* 首任务丢失检测只检查每个 agent 的第一条定向分配。
* 失败先后按故障 agent 首次窗口内超时的时刻排序；两个 agent 在同一毫秒超时时，按 agent 名排序。
* 故障计划（锚点、起点、长度）由编排执行并写入 run.json；流水线只核对共享网络窗口的长度（设计规则），不核对起点。
* 图为静态 PNG（浅色背景），点数较少时只画散点和中位数，不画箱线图。

## 需要你决定的事项

1. **H1 在 4 MiB 下的暴露风险**（威胁效度 8）：正式 Linux 的 persistent-malicious 文件大小。若仍用 4 MiB，19/20 型的“零暴露 / 单次暴露”失败有可能重现；判定标准没有改，是否调整文件大小或如何在报告中处理，由你决定。
2. **Linux 正式编排**：故障计划字段（`fault.anchor_utc`、`anchor`、`onset_ms`、`duration_ms`、`duration_rule`、`start_utc`、`end_utc`，以及 `gate_passed_utc`、`coordinator_started_utc`），还有必需的 `budget_seconds`、`received_matches_source`（及两个 SHA-256），都要与 `tools/make_stage0_runs.sh` 保持一致。正式文件大小确定后，按它设定 `budget_seconds`。

## S2 补充研究（`s2/analysis` 分支，预登记 S2 v0.3.1）

```bash
python3 analysis/analyze.py S2_RUNS_ROOT -c analysis/hypotheses-s2.json -o OUT_DIR
cd analysis && python3 -m unittest discover -s tests -t .   # 165 个测试（原 117 个 + tests/test_s2.py 的 48 个）
```

* 新增 `trustan/s2.py`（S2 的指标、性质判定和条件汇总）、`hypotheses-s2.json`、`tests/test_s2.py`；`stats.py`、`hypotheses.py`、`report.py` 只做了增量修改。正式和 S1 的配置不会进入新代码：在 `e62e44a` 和本分支上用两套冒烟数据（stage0、stage5 格式）跑正式分析，24 个输出文件（含图）逐字节相同。
* S2 运行目录除正式的 `events.jsonl` / `run.json` 外，还需要编排程序写入 `fault-<agent>.jsonl`（agent 的 `-fault-log`）、`coordinator.log`（requeue 恒等式用到其中的 summary 行）和 `orchestration.json`（`s2_het_rate_bytes_per_second`）。
* 运行按 condition_id（run_id 前缀 `S2-<条件>-`）选取，不按 scenario/mode/variant。`hypotheses-s2.json` 内嵌条件表（每个条件的标签、预算类别、预期次数）和锁定参数（`s2_locked_parameters`，锁定时从编排程序的 `S2-LOCKED-PARAMETERS.json` 复制）。以下情况分析直接停止（`S2AnalysisError`，`analyze.py` 退出码 4，不写输出）：输入里有 pilot（`S2-PILOT-*`）或条件表以外的运行；运行的标签和它的条件不符；某个条件的有效运行数不等于预期；运行的预算不等于其类别的锁定预算；HET 运行的令牌桶速率不等于锁定速率；write_failed 记录前后不一致；fault-log 记录缺少 chunk 或 attempt。锁定参数为 null 时分析拒绝运行。
* 检测率 = 检测到 /（检测到 + 漏检）；只有被接受（completed）的结果算漏检，不知道 Receiver 判定的情况按原因记为"无法判定"，不进分母。多条款性质的合并规则：任一条款为 False 即 False；没有 False 但有 None 为 None；否则 True（P-PM、P-TEMP 用 S2 自己的实现，正式判定不改）。锁定参数里 `het_executable` 必须填写；为 false 时不期望任何 HET 运行，H2b′、P-HET、X01 报告为"未能执行"。
* `formal_budget_seconds` 在 S2 配置里为 null：S2 各类别预算不同，按条件逐个核对锁定预算（否则非 60 s 的运行会被正式的预算检查判为 INCOMPLETE）。
* **Windows 上请用 UTF-8 模式运行**：`python -X utf8 analysis/analyze.py …`、`python -X utf8 -m unittest discover -s tests -t .`。代码按 Linux 的默认 UTF-8 编码打开文件；Windows 默认的 cp1252 会让 9 个原有测试在读取含非 ASCII 字符的文件时报 `UnicodeDecodeError`（在未改动的 `e62e44a` 上同样如此），这是环境差异，不是代码问题。
