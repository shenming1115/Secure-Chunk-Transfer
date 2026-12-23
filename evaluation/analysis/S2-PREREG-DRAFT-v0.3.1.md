# S2 补充研究预登记（草稿 v0.3.1，2026-11-04，锁定前最后一轮审查后修改，未锁定）

> 状态：**草稿**。审查者批准并按第 13 节完成锁定之前，不运行任何 S2 运行，包括 pilot。仍需审查者确认的事项汇总在第 14 节。

## v0.3.1 相对 v0.3 的改动（锁定前最后一轮审查 F1–F5、G1–G9，2026-11-04）

审查对象：Go `0439f16`、编排程序 `5221196`、分析 `a98d404`、plan.csv、pilots.csv。审查者确认上一轮 A1–A14、B1–B15 已修好。本轮改动的提交：Go `48e12c3911568b7b80271d6cde9f72dd71ba7b86`，编排程序 `4f05fcb526f015513b3db5bbc8d91940b7d358c3`，分析 `f5163ffa0b2a1ccce827ca860d578e5d7aeed7c4`（见第 1、13 节）。**审查者已同意 F1 的兜底处理**（2026-11-04）：在 2 s lease 下取满足约束的最慢一档，如实记录实际倍数，报告里写明"约 1.7–1.8 倍而非原定 4 倍"及原因。

| 意见 | 处理 | 位置 |
|---|---|---|
| F1 HET 候选可能全部不满足 lease 约束 | 修。(1) 候选由 4 档扩为 9 档：在原有 655360、524288、393216、262144 B/s 之上加 2097152、1572864、1048576、786432、720896 B/s，每档 2 次，pilot 53–62 顺延在现有 pilot 之后（原有序号和种子不变），pilot 共 62 个；(2) 估算写进 S2-PLAN §16：正常 agent 每块约 0.40–0.46 s，"约 4 倍"需要 1.6–1.8 s，必然违反"p95 < 1 s"，**没有任何一档能在理论上同时满足两者**，lease 约束下最多约 2 倍；预计有余量地满足 lease 约束的明显变慢档为 1048576、786432（另有 720896 勉强、655360 临界）；(3) 兜底规则：取满足 lease 约束的、与 4 倍最接近的一档，没有一档达到 4 倍时就是最慢的合格档，记录实际倍数；连最快的一档都不满足时，HET 条件不运行，H2b′ 判为"未能执行"并如实报告，锁定后不加候选；(4) 标定 pilot 出现 FAIL（含超预算）时，该档判为不合格，不重跑 | §9、S2-D19、S2-PLAN §16 |
| F2 Go 测试日志 | 修。在锁定用的 Go 提交上跑审查者给的三条命令和全量 `go test ./...`，完整日志放进下一次审查 zip；失败如实报告 | §13 |
| F3 检测分类 | 修。只有被接受的结果（`completed`）才算漏检；`failed`（上传出错、回执缺失）、迟到被忽略（stale）、重复被忽略、撞上 `write_failed`、没有结果事件、其他被忽略的情况都归为"无法判定"，按原因分别计数并报告，不进检测率的分母（分母 = 检测到 + 漏检）；`test_detection_outcomes` 改为固定新的分类 | §5.2、§7.4 |
| F4 条款"不可评估"掩盖确定的失败 | 修。所有多条款性质（P-PM、P-TEMP、P-SH、P-HET、P-ATK）都按同一规则合并：任何条款为 False → 整次运行 False；没有 False、但有 None → None；全部为 True → True。P-PM 和 P-TEMP 原来直接调用正式代码的判定（同样会掩盖），现在改用 S2 自己的实现（`s2_pm_integrity_and_isolation`、`s2_temp_h2a_with_exposure`），正式代码不改，正式输出 24 个文件逐字节相同；每个性质都有测试 | §5.2 |
| F5 第 14 节过期 | 修。v0.2 的 4 个待确认事项改为"已决定（v0.2.1）"，并补上本轮的处理 | §14 |
| G1 `duration_ms` 缺失填 0 | 修。完成结果必须带 `duration_ms` 且 > 0，否则报错。出处：`cmd/coordinator/main.go` 发出 result 事件时写入 `DurationMS: result.DurationMS`，即 agent 的 `protocol.ChunkResult.DurationMS`（JSON `duration_ms`）；事件字段带 omitempty，所以缺失等于 0 | §9 |
| G2 锁定附录检查不完整 | 修。`status == "locked"` 时要求所有值非 null、两类提案的 SHA-256 都在；附录 schema 加入实际倍数、p95、超时次数和 `het_executable` 字段 | §9、§13 |
| G3 finalize 的空窗 | 修。`effective_outcome` 为空时 finalize 判 INCOMPLETE 并写停批标记；`delete_payloads` 只捕获 `OSError` 和 `ValueError`，SIGTERM 引起的 `EvidenceError` 照常抛出（有测试） | §11 |
| G4 第二道磁盘闸门 | 修。executor 的检查把本次已复制的 payload 大小加回，门槛仍是运行前 4 GiB | §11 |
| G5 B15 的 Linux 核对要到锁定后才跑 | 披露。处理规则预先写进 §9 | §9 |
| G6 pilots.csv 交错 | 修。pilots.csv 按 fixture 分组（64 MiB → 256 MiB → 1 GiB），组内按序号；序号是 pilot 的身份，不是运行顺序；S2-README 写明按 fixture 分批执行 | §9 |
| G7 B3 带来的新机制 | 披露（S2-D7、S2-D11），不改代码；K04、K05、X01 按 agent 报告 `write_failed` 次数（分析已实现） | S2-D7、S2-D11 |
| G8 分析的小问题 | 修。已验证的运行里出现没有重派的 `write_failed` 一律报错（包括 attempt = 8）；`write_failed` 之前没有对应 (chunk, attempt) 的派单时报错；`s2_max_attempts` 字段删除（新规则不再需要最大尝试次数）；取不到 run.json 的文件大小时报错，不再退回其他来源；B2 的 Go 测试改为精确相等（S = 0 和 O = 0 两种情况） | §7.1 |
| G9 `s2_check.py` 遇到第一个失败就退出 | 修。跑完全部检查，最后汇总失败项再退出 | §13 |

## v0.3 相对 v0.2.2 的改动（锁定前审查意见 A1–A14、B1–B15，2026-11-04）

审查对象：预登记 v0.2.2、编排程序 `44da461`、分析 `497f645`+`fc46bc7`、Go `91402b2..6f684f5`、plan.csv、pilots.csv。下表中"修"是代码已改，"披露"是不改代码、写进本文件。本轮改动的提交：Go `0439f16dd40acb3e4497659651c3c7c235319c6d`，编排程序 `52211961e55c08e546dcc32e8716c6b0b4193475`，分析 `a98d4047df6b8b20e6eb07410398549a277491dd`（见第 1、13 节）。

| 意见 | 处理 | 位置 |
|---|---|---|
| A1 X07 = K05 | 修。X07（HET, static-round-robin, full）删除，ID 保留不用；HET 下 static-round-robin 的描述性数据取自 K05。X02–X16 由 15 格变为 14 格（75 → 70 次），plan 由 430 行变为 **425 行**。生成器断言没有两个条件的 (scenario, mode, variant) 相同（只有 X07 一处）。分析一律按 condition_id（run_id 前缀 `S2-<条件>-`）选运行，每个条件断言有效运行数 = 预期次数，输入中出现 pilot（`S2-PILOT-*`）或条件表以外的运行即停止分析 | §4.4、§4.6、§7.5、S2-D17 |
| A2 STB 每次 INCOMPLETE | 修。`prepare_stale` 加入短时角色（`observe()` 两处、`cleanup()`）；另发现 `bound_exec.py` 的角色白名单里也没有 `prepare_stale`，一并加入 | 编排 |
| A3 G07 每次 INCOMPLETE | 修。`cleanup()` 按启动的倒序遍历所有已登记角色，a4–a7 的结束计数随之补上；`bound_exec.py` 白名单加入 a4–a7 | 编排 |
| A4 netem / CP1 拓扑可被绕过 | 修。按 condition_id 和预算类别在代码里直接拒绝（含 pilot），不再读 profile 里的审批字符串（字段已删除）。tc/netem 和 CP1 拓扑的实现提交审查、并经审查改动源码之后才能解除 | §4.4、§4.5、§9 |
| A5 规模扫描顺序 | 修。排序键：phase → fixture 组（按文件大小，64 MiB → 256 MiB → 1 GiB，G02 最后）→ 组内 SHA256-sort。plan.csv 新增 `fixture`、`stale_fixture` 两列，每个 phase 内同一 fixture 连成一块；STC/STB 的上一版 fixture 在 DC 本地，不影响 SG 批次；launcher 核对 SG 批次的 fixture 和行的 fixture 一致 | §9 |
| A6 HET 速率和预算未固定 | 修。新增锁定附录 `S2-LOCKED-PARAMETERS.json`（编排程序的交付成员，SHA-256 由 `S2-SHA256SUMS` 固定）：HET 速率先填（标定后），各类预算后填，`status` 变为 `locked` 之前 plan 行一律拒绝运行。request.json 和 orchestration.json 记录实际传给慢 agent 的速率和附录的 SHA-256（run.json 保持正式的 23 个字段）。分析配置 `s2_locked_parameters` 在锁定时复制同样的值，分析断言每次运行的预算等于其类别的锁定预算、每次 HET 运行的速率等于锁定速率 | §9、§13 |
| A7 write_failed 断言 | 修。新规则见 §7.1；两个反例和"经过 `evaluate()` 不被吞掉"都有测试；`analyze.py` 遇到 `S2AnalysisError` 退出码 4、不写输出 | §7.1 |
| A8 漏检被掩盖 | 修。按审查决定：有 missed 即判 False；撞上 write_failed 的注入不进分母、单独计数并报告；一次运行的全部注入都无法判定时 (c) 判为"不可评估"并单独列出；fault-log 记录缺少 chunk 或 attempt 时报错 | §5.2、§7.4 |
| A9 检测率分母 | 修。分母 = 全部注入 − 撞上 write_failed 的注入；"检测到 /（检测到 + missed）"并列报告 | §7.4 |
| A10 H3a′ 阈值浮点误差 | 修。用有理数精确比较（`k_a·n_b − k_b·n_a` 对 `0.5·n_a·n_b`）。其他阈值检查结果见 §8 | §5.1、§8 |
| A11 round-robin 容量判断 | 修。round-robin 改为调用调度器自己的可用性准入（`scheduler.State.AvailabilityAdmits`：真实选择路径在任何 trust 规则之前的那些检查，顺序和定义相同）；表驱动测试在相同状态下比较它、`DecisionTrace` 的排除原因和真实的 `SelectAgentForChunk`，包括心跳刚过期、in-flight 刚减少、两种 in-flight 来源不一致等边界 | §1、S2-D6 |
| A12 `-strict-targeting` | 已确认：Coordinator 默认值为 true，round-robin 模式不会退出；编排程序不传这个 flag（离线检查断言），正式模式的参数不变 | §1 |
| A13 删除 payload | 修。只有 run.json 读回后含有非空、且和文件一致的 SHA-256 才删除；删除出错只记录（`payloads_kept`），不抛出，orchestration.json 和 mapping 照常更新；JetStream store（`nats-data`）每次运行后删除 | §11 |
| A14 磁盘闸门 | 修。剩余空间 < 4 GiB 时，在复制 payload 之前判 INCOMPLETE、写停批标记；executor 启动时再检查一次 | §11 |
| B1 cp1-fixed 残留机制 | 修（加测试）+ 披露。经过 `ApplyVerifiedResult`、租约超时和迟到结果的集成测试断言：只有三种状态，隔离原因只有 `cp1_*`，不出现 `operational_cooldown`。超时后迟到的结果扣 −0.10（超时）加 −0.15（stale）。正式 fixed 模式的 penalty 计数和 `Suspicious` 标志、S/O 的证据更新仍会运行，但不参与 cp1-fixed 的任何决策 | S2-D6 |
| B2 cp1-additive 截断 | 修。改用原始的 S、O（不再取 `max(0.01, ·)`）；trust 关闭时取 1 的规则保留，cp1-additive 的配置两者都开 | S2-D6 |
| B3 HET 离开流式路径 | 修。令牌桶放进流式路径，慢 agent 和其他诚实 agent 走同一条数据路径。披露：令牌桶由同一个 agent 的两个 worker 共用，R 是这个 agent 的总速率 | §3、S2-D11 |
| B4 最终确认轮询 | 修。从 50 ms 起步，每次翻倍，最长 1 s。披露：64 MiB 的确认上限是 69.6 s，大于中心点的 60 s 预算，中心点上起作用的是运行预算 | S2-D2 |
| B5 Receiver 收尾 | 修 + 确认。写 ledger 失败时，在释放锁之前撤回"已验证"（有测试）；流式上传中已完成的块（相同或不同数据）在锁外哈希期间不会写输出（有测试；写盘只在锁内、且只对未完成的块）；逐行核对 `publishFinalLocked`：只有最后一处返回 nil，其余分支都返回错误，拆分后正式路径不会变成"已验证" | S2-D2 |
| B6 F2 等价性证据 | 确认。`main.go` 中 `maxInFlight` 检查和 `publishTask` 之间没有 `continue`（只有在 `publishTask` 之前的 `break`）。调度器里不进 JSON 的状态只有 `ReceiverEvidenceKeyring`、`EvidenceKeyring`、`Inventory`（S2 中都为空）和 provenance 专用的 `securityEvidenceAuthorized`；调度器没有随机数生成器 | S2-D4 |
| B7 checkpoint 节流 | 披露：分析不使用 checkpoint，也不使用 `checkpoint_saved` 的数量 | S2-D3 |
| B8 pilot 预算 | 修。pilot 预算按 pilot 类别填在 pilot profile 里 | §9 |
| B9 HET 标定提案 | 修。`sg_reconcile.py s2-het-rate-proposal`：按 §9 的规则自动给出速率（有合成数据测试） | §9 |
| B10 CP1 拓扑 pilot | 随 CP1 拓扑的实现一起注册 | §4.5 |
| B11 fault-log 不一致 | 修。所有注入 agent（PM 的 evil agent、SH 的 on-off agent、所有攻击 agent）都开 `-fault-log`。披露：F 组 = 正式 flag + 只供分析、只写本机的 `-fault-log` | §1、§3 |
| B12 分析的其他问题 | 修。重传比例的分母用 run.json 的 `file_size_mb`（FAIL 运行也一样，和 final 事件的字节数不一致即报错）；H2b″ 中 FAIL 运行以实测比例计入；每次运行的值存放在该运行的对象上（不再用以 `id()` 为键的缓存）；P-TEMP 中窗口超时未知归为"未知"；`intermittently_unavailable` 算诚实（P-SH 检查 3 个诚实 agent，有测试）；没有数据的条件在报告中标为"缺失" | §5.2、§7.1 |
| B13 benchmark 方法 | 修（`cmd/s2-hashbench`，提交 `105de11`，报告 schema v2）。初步结果作为初步结果保留 | §13、S2-D18 |
| B14 元数据 | 修。`hypotheses-s2.json` 的说明改为 v0.3，偏差写到 S2-D18，lease 说明按场景；锁定时在最终的分析提交上重跑"正式输出 24 个文件逐字节相同"（本轮已在新代码上重跑，0 个不同）；种子断言补上 smoke 和 `config/experiments/*` | §9、§13 |
| B15 Linux 上未验证的点 | 修。pilot 里加 1 次 STC、1 次 STB（`stc-check`、`stb-check`），检查 manifest 的 `file_version` 是否为字符串 "0"、`session_id` 的键名、冻结版 agent 是否有 `-slow` | §9 |
| 审查之外发现的问题 | 修。(1) `hypotheses-s2.json` 的 `formal_budget_seconds` 为 60，分析入口会把预算不等于 60 s 的运行（G 系列、HET、TEMP、SLOW3）全部判为 INCOMPLETE：改为 null，改由 A6 的逐类核对代替；(2) 锁定前 DC 上 1 GiB 诊断 smoke 用过 agent 种子 26100001–26100004，和原来的 pilot 种子重叠：pilot 种子改为 `26100000 + 10·序号`，各 pilot 的 agent 种子也互不重叠 | §9 |

## v0.2.2 相对 v0.2.1 的改动（审查者 2026-11-04 的决定）

| 决定 | 改动 | 位置 |
|---|---|---|
| lease | lease 按场景：PM 和新攻击场景（STC、STB、MDT-*、RPL、FRG）10 s；SH、TEMP、HET、SLOW3、NORM 2 s；规模扫描（PM）基数 10 s，比例规则不变；新增偏差 S2-D16（lease 随 chunk 大小变化是有意的混杂） | §2、§3、§4.3、§12 |
| HET 约束 | HET 的 lease 约束（派单到结果 p95 < 1 s、超时 = 0）按 HET 的 2 s lease 检查 | §9 |
| `write_failed` 例外 | 同意：运行已结束、或该块已用完重试次数而没有再派单的情况单独计数并报告；其他不一致一律报错停止 | §7.1 |
| 分析流水线 | 正式输出 24 个文件逐字节相同这一点写进锁定记录 | §13 |
| benchmark | BLAKE3 vs SHA-256 benchmark 在锁定前完成并交审（`cmd/s2-hashbench`，提交 6f684f5） | §1、§13 |
| 编排程序（写编排程序时确定的事实） | 上一版 manifest 用 `-file-version 0`，当前文件保持正式默认 `-file-version 1`（所有场景和正式一致）；注册 pilot 50 个（HET 标定 8 个 + 每个预算类别 3 个），总量约 480 次；每次运行在 run.json 写入 SHA-256 后删除 source.bin 和 received.bin | §3、§4.6、§11 |

## v0.2.1 相对 v0.2 的改动（审查者的 4 个确认点）

| 确认点 | 改动 | 位置 |
|---|---|---|
| 1 | 每次运行记录触发隔离的规则（adaptive 两条件 / repeat3 门 / 其他），描述性报告；报告说明 repeat3 门只计已认证的安全证据 | §5.2、§5.3 |
| 2 | 分析中断言："`write_failed` 直接引起的重派"次数必须等于 `write_failed` 结果次数，不等就报错 | §7.1 |
| 3 | 削减只允许三项，按顺序：(a) X17–X30 的 cp1-fixed 部分；(b) X02–X16 的 SH 场景；(c) X31。确认性条件、衔接、规模扫描、netem、CP1 拓扑、X01 都不削减 | §4.6 |
| 4 | HET 标定的 4 倍比例用 agent 自报的 `duration_ms`；lease 约束（p95 < 1 s、超时 = 0）用 Coordinator 观察到的"派单到结果"时间检查 | §9 |

## v0.2 相对 v0.1 的改动

| 审查意见 | 改动 | 位置 |
|---|---|---|
| A1 | TEMP（K07）改用 S1（code-v5）的时间表，每次运行做故障生效检查，新增偏差 S2-D14；核对了其他场景的注入生效方式：正式数据中 SH 的故障窗口 120/120 生效，TEMP 0/60 | §2、§3、§5.2、§12 |
| A2 | HET 的限速规则加上 lease 约束：慢 agent 单块耗时 p95 < 1 s，pilot 中慢 agent 超时必须为 0；冲突时 lease 约束优先，记录实际倍数 | §3、§9 |
| A3 | HET 的预算 pilot 中 adaptive 和 static-round-robin 各跑 3 次，按两者合并后的最大值推导；X01 用同一预算 | §9 |
| A4 | P-ATK 加上检测条款（检测率 = 1）和隔离条款，并在锁定前写明预期机制（锁定前在本机用真实 Sender/Receiver/scheduler 测过）；逐条款报告 | §5.2 |
| A5 | 分析流水线和 plan 生成器在锁定前实现并测试；plan.csv 由审查者独立重新生成并比对 SHA-256 | §13 |
| A6 | H3a′ 另加性质判定 P-H3a′-F1（K01 中 on-off 被隔离 20/20，Clopper-Pearson）；1 GiB 的时长和所有预算以 pilot 为准；P-SH 的 shared_network_degraded 先决条件每次运行都检查并单独报告 | §5.1、§5.2、§10 |
| B5 | H2b″ 的确认性检验用"去掉 `write_failed` 之后"的重传字节；包含它的总值作为描述性指标 | §7.1 |
| B6 | 上一版 fixture 的 IV 确定为 01 02 … 10，key 和 IV 写进锁定附录，两边独立生成并比对 SHA-256 | §3、§13 |
| B7 | 不预先压缩；预先写好削减规则（确认性条件永不削减，最先跑）；运行顺序：确认性 → 衔接 → 规模扫描 → 描述性 → netem → CP1 拓扑 | §4.6、§9 |
| B1–B4、B8 | 按审查决定保留（F 组、K09–K12 各 10 次、衔接用 PM、Fisher + Newcombe 阈值 0.50、X02–X16 保留 SH、X17–X30 两个模式都跑） | §4、§5 |

## 0. 目的和范围

S2 是正式实验（200 次运行，C01–C10，锁定于 2026-10-11）和 S1（C05–C07 复跑）之后的补充研究，目的是兑现 CP1（2026-08-11 提交版，`Chng_Shen_Ming_24018566_CP1.docx`）中正式实验还没有覆盖的承诺（对照表见 S2-PLAN §11）：

1. CP1 §3.15.1 的四种模式对比，包括 **static round-robin**；
2. CP1 §3.8.1 的加法评分和 §3.8/§3.9.1 的 fixed-threshold 基线（CP1 原文版本）；
3. CP1 §1.7 和 §3.14 的核心威胁：stale content、metadata tampering、replay、forged completion；
4. CP1 §3.12 的慢但诚实 agent、文件大小、chunk 大小和 agent 数；
5. CP1 §1.6 O3 和 §3.7 的 BLAKE3 开销（benchmark 另做，不属于本预登记的运行）；
6. CP1 §1.7 把 agent 部署到其他主机（CP1 拓扑，描述性，放在最后）。

**不变的部分**：正式实验和 S1 的数据、结果、预登记、冻结的编排程序和分析提交都不改。S2 是独立的研究，有自己的种子区间、分析随机种子和 Holm 族。

## 1. 被测系统（SUT）

- 代码：分支 `feature/s2-cp1-completion`，当前 HEAD 为 **`48e12c3911568b7b80271d6cde9f72dd71ba7b86`**（锁定时以锁定记录中的提交为准）。它基于 `91402b2`（`stage0-frozen`），只增加 S2 的改动，**全部默认关闭**：

| 提交 | 内容 | 默认 |
|---|---|---|
| e8e71b2 | 单接收端异步收尾 `-async-finalize`（Receiver）、有上限的最终确认轮询 `-async-final-confirm`、checkpoint 节流 `-checkpoint-min-interval` | 关 |
| 8b442fc | agent 注入：stale content、stale bundle、metadata 字段、令牌桶限速，以及只供分析用的注入日志 `-fault-log` | 关 |
| 92bcc0d | 主循环基准测试（只有测试代码） | — |
| 6a04e04 | `-dispatch-saturation-break` | 关 |
| d3a4739、fa9715c | 模式 `static-round-robin`、`greedy-round-robin`、`cp1-fixed`、`cp1-additive` | 只能用新的 mode 名启用 |
| 6f684f5、105de11 | `cmd/s2-hashbench`：BLAKE3 vs SHA-256 benchmark（独立命令，不影响被测系统；105de11 是按审查意见 B13 改进的测法） | — |
| 48e12c3 | cp1-additive 的 S = 0、O = 0 精确测试（G8，只有测试代码） | — |
| 0439f16 | round-robin 改用调度器自己的可用性准入（A11）；cp1-additive 用原始 S、O（B2）；令牌桶放进流式路径（B3）；最终确认轮询退避（B4）；Receiver 写 ledger 失败时撤回已验证标记（B5）；cp1-fixed 集成测试（B1） | 新增部分只在 S2 模式或 S2 flag 下生效 |

- **flag 组**：
  - **正式 flag 组（F）**：和正式 C 计划完全相同的 flag，所有 S2 flag 关闭；注入 agent 另加只供分析、只写本机的 `-fault-log`（B11）。`-strict-targeting` 保持 Coordinator 默认值 true，编排程序不传（A12）。
  - **S2 flag 组（S）**：F 组加上 `-checkpoint-min-interval 1s`（Coordinator）、`-dispatch-saturation-break`（Coordinator）、`-async-final-confirm`（Coordinator）、`-async-finalize`（Receiver）。
- 默认值下行为和 `91402b2` 一致的证据：
  - scheduler 只有新增代码，只能通过两个新的 omitempty 配置字段进入；
  - 正式配置的 digest 不变（`c61cb292…`，有测试）；
  - 4 种正式策略的 agentScore 和冻结版表达式逐位相同（有测试）；
  - F2 有逐轮决策等价测试；
  - checkpoint 节流有决策等价测试；
  - 注入日志开和关时结果相同；
  - 全部现有测试通过。

  注意：正式 scheduler 本身在两次运行之间不可复现（`DueTasks` 按 map 顺序处理），所以"和 91402b2 逐事件相同"无法用两次运行来验证，这一点如实披露（偏差 S2-D12）。

## 2. 环境和中心点（和正式相同）

- 拓扑：SG 只跑 Sender（`:9000`）；DC（Debian 13、2 vCPU、无 AVX2）跑 Coordinator、Receiver、NATS（JetStream，stream 按正式线格式预建）和全部 agent；两边经公网连接。
- 中心点：64 MiB 公开 fixture（AES-256-CTR，key 00…1f，IV 00…0f，SHA-256 `4926336c…`）、256 KiB chunk、manifest v2、4 个 agent、`-workers 2`、`-max-attempts 8`、`-tick 250ms`、**lease 按场景**：PM（和正式相同）以及新的攻击场景 STC、STB、MDT-*、RPL、FRG 为 10 s（结构和 PM 相同：1 个持续攻击者加 3 个诚实 agent，便于和 PM 比较）；SH、TEMP（和正式相同）以及 HET、SLOW3、NORM 为 2 s、门控启动（stream 预建，所有 agent 打出 `listening on targeted=` 之后才启动 Coordinator）。
- **故障时间表（按场景）**：
  - **SH**：沿用正式时间表（锚点 + 1500 ms，窗口 `6000 + 200·(seed%3)` ms）。正式数据中受故障的 agent-run 有 120/120 在窗口内出现过超时（`f_agents.csv` 的 `window_timeouts`），说明这个时间表有效。
  - **TEMP**：**改用 S1（code-v5）的时间表**：参数已从 code-v5 核对（`dc_support.py:100–200`，code-v5 副本 `code-v5-copy.tgz` SHA-256 `3a1dbd63…`，其 `B-SHA256SUMS` 为 `1a10038d…`，与 S1 锁定记录一致）：`S1_COORDINATOR_DELAY_MS = 5000`（Coordinator 在锚点 + 5.0 s 定时启动；code-v5 注释：门控最长观察值 3.4 s），`S1_FAULT_OFFSET_MS = 4000`（故障窗口在 Coordinator 定时启动后 4.0 s，即锚点 + 9.0 s 打开），窗口时长 `2500 + 200·(seed%3)` ms，受影响的 agent 为 `temporary-agent`。这些参数原样写进锁定附录。原因：正式时间表下 TEMP 的 60 次运行中受故障 agent 的窗口内超时为 0/60，H2a 等于没测（正式偏差 D9）。见 S2-D14。
  - **HET、PM、STC、STB、MDT-*、RPL、FRG、SLOW3**：都是按比率（rate）注入或固定行为，进程启动时就生效，从第一个任务开始起作用，不依赖时间窗口。注入日志会记录每一次实际发生的注入，可以逐次核对。
- Receiver 用正式 build 的默认值，**包括 `-max-concurrent-writes 4`**（偏差说明见 S2-D7）。
- 完成时间 = 第一次派单到第一次已验证的最终事件。
- 每次运行的预算：沿用正式的推导规则 `ceil(max pilot 完成时间 × 3 / 10) × 10` s。中心点沿用正式的 60 s；其他配置类别各自用 pilot 推导（第 9 节）。超过预算记为 FAIL（`budget_exceeded`），在完成时间比较中按预算值计入。
- 失败分类沿用正式：系统本身的行为一律记为 FAIL，不记为 INCOMPLETE；只有测试脚本或基础设施的问题才记为 INCOMPLETE。

## 3. 场景（agent 配置）

| 代号 | 场景 | agent 配置 |
|---|---|---|
| NORM | 正常传输 | 4 个诚实 agent |
| PM | persistent-malicious（正式） | 1 个 `-tamper-rate 1.0`，3 个诚实 |
| TEMP | temporary-timeout-and-recovery（正式） | 正式配置（1 个 agent 在故障窗口内超时） |
| SH | shared-network-fault-with-malicious-control（正式） | 正式配置：on-off agent（`-on-off-period 4 -on-off-malicious 1`）、2 个同时受网络故障的诚实 agent、1 个诚实 agent |
| HET | 异构：慢但诚实 | 1 个令牌桶限速的诚实 agent（`-rate-limit-bytes-per-second R -rate-limit-burst-bytes B`），3 个正常诚实 agent。R 在 pilot 中确定（规则见 §9），之后不再改（S2-D11） |
| STC | stale content | 1 个 agent `-stale-content-rate 1.0`（上一版 fixture，按相同 offset 和 size 截取），3 个诚实 |
| STB | stale bundle | 1 个 agent `-stale-bundle-rate 1.0`（上一版的 manifest 加对应数据，旧 session），3 个诚实 |
| MDT-o / MDT-i / MDT-s | metadata tampering | 1 个 agent `-metadata-tamper-rate 1.0`，字段分别为 offset、index、session，3 个诚实 |
| RPL | replay | 1 个 agent `-replay-rate 1.0`，3 个诚实 |
| FRG | forged completion | 1 个 agent `-forge-completed-rate 1.0`，3 个诚实 |
| SLOW3 | 固定延迟的慢 agent | 1 个 agent `-slow 3s`（大于 lease），3 个诚实 |

- 上一版 fixture（STC、STB 用）：64 MiB，AES-256-CTR 加密全零，key 00 01 … 1f（同正式），**IV 01 02 … 10**（审查者已同意）；上一版 manifest 在每次 STB 运行中用该运行的临时密钥生成，`-file-version 0`，有自己的随机 session；当前文件保持正式默认的 `-file-version 1`（所有场景都和正式一致）。key 和 IV 都是公开值，写进锁定附录，DC 和本机两边独立生成并比对 SHA-256，做法和正式 fixture 相同。
- 所有注入 agent 都开启 `-fault-log`（PM 的 evil agent、SH 的 on-off agent、所有攻击 agent）。注入日志只写在本机，只用于计算检测率，不发给 Coordinator。
- HET 的慢 agent：令牌桶作用在和其他诚实 agent 相同的流式路径上（B3）；令牌桶由该 agent 的两个 worker 共用，R 是这个 agent 的总速率。

## 4. 条件表

**次数**：确认性条件每个 20 次；描述性条件每个 5 次（CP1 §3.12 "至少 5 次"），另有注明的除外。所有条件共用同一组 rep 种子（配对设计，和正式相同）。

### 4.1 确认性条件（F 组，64 MiB 中心点）

| ID | 场景 | 模式 | 次数 | 用于 |
|---|---|---|---|---|
| K01 | SH | dual-trust-adaptive-repeat3 | 20 | H3a′；H2b″；repeat3 性质 P-SH |
| K02 | SH | dual-trust-adaptive | 20 | H3a′ 对照；H2b″ 对照 |
| K03 | SH | verification-driven-fixed（正式 fixed） | 20 | H2b″ |
| K04 | HET | dual-trust-adaptive | 20 | H2b′ |
| K05 | HET | static-round-robin | 20 | H2b′ 对照 |
| K06 | PM | dual-trust-adaptive-repeat3 | 20 | repeat3 性质 P-PM |
| K07 | TEMP | dual-trust-adaptive-repeat3 | 20 | repeat3 性质 P-TEMP |
| K08 | HET | dual-trust-adaptive-repeat3 | 20 | repeat3 性质 P-HET |
| K09 | STC | dual-trust-adaptive-repeat3 | 10 | repeat3 性质 P-ATK |
| K10 | STB | dual-trust-adaptive-repeat3 | 10 | 同上 |
| K11 | MDT-o | dual-trust-adaptive-repeat3 | 10 | 同上 |
| K12 | RPL | dual-trust-adaptive-repeat3 | 10 | 同上 |

确认性合计 **200 次**。选择 F 组（审查者已同意）的理由：确认性条件要和正式实验直接可比；64 MiB（256 块）时 checkpoint 和派单的 O(N²) 成本很小（本机每轮主循环约 3.5 ms；正式实验在 PM 和 TEMP 场景下，诚实 agent 的 penalty 从未达到 3，按 CP1 定义的 FPR 为 0，见 S2-PLAN §14 第 14 条）；衔接条件 B01/B02 会检验 S 组在中心点是否改变结果。K09–K12 每个 10 次，是为了控制总时长（审查者已同意）。其余攻击（MDT-i、MDT-s、FRG）在 X17–X30 中描述性报告。

### 4.2 衔接条件

| ID | 场景 | 模式 | flag | 次数 |
|---|---|---|---|---|
| B01 | PM | dual-trust-adaptive | F | 5 |
| B02 | PM | dual-trust-adaptive | S | 5 |

比较完成时间、F1、诚实 agent 的 ΔS、超时次数、requeue 次数（描述性，第 7.4 节）。场景选 PM（可以同时得到 F1 和 ΔS；审查者已同意）。

### 4.3 规模扫描（S 组，PM，dual-trust-adaptive，每个 5 次；中心点即 B02）

| ID | 文件 | chunk | agent 数 | 块数 | lease |
|---|---|---|---|---|---|
| G01 | 256 MiB | 256 KiB | 4 | 1024 | 10 s |
| G02 | 1 GiB | 256 KiB | 4 | 4096 | 10 s |
| G03 | 64 MiB | 64 KiB | 4 | 1024 | 10 s |
| G04 | 64 MiB | 1 MiB | 4 | 64 | 40 s |
| G05 | 64 MiB | 4 MiB | 4 | 16 | 160 s |
| G06 | 64 MiB | 256 KiB | 2 | 256 | 10 s |
| G07 | 64 MiB | 256 KiB | 8 | 256 | 10 s |

- lease 规则（预先声明）：基数为场景的 lease（PM 为 10 s）；chunk ≥ 256 KiB 时为 `10 s × chunk / 256 KiB`（1 MiB → 40 s，4 MiB → 160 s），chunk < 256 KiB 时仍为 10 s（64 KiB → 10 s）。lease 随 chunk 大小变化是**有意的混杂**，见偏差 S2-D16。
- 所有条件的块数都 ≤ 4096（S2-D5）。
- G06/G07 中的恶意 agent 都是 1 个。G07 在 2 vCPU 的 DC 上有 CPU 争用，要记录 CPU。

### 4.4 描述性条件（F 组，64 MiB）

| ID | 内容 | 模式 | 次数 |
|---|---|---|---|
| X01 | HET | greedy-round-robin（探索性，H2b′ 的解读要结合它） | 10 |
| X02–X16（不含 X07） | CP1 模式对比：场景 {PM, HET, SH} × 模式 {static-round-robin, performance-only, verification-only, cp1-fixed, cp1-additive}，去掉 (HET, static-round-robin) 一格 | 各模式 | 14 × 5 = 70 |
| X17–X30 | 攻击检测：场景 {STC, STB, MDT-o, MDT-i, MDT-s, RPL, FRG} × 模式 {dual-trust-adaptive, cp1-fixed} | 各模式 | 14 × 5 = 70 |
| X31 | SLOW3 | dual-trust-adaptive | 5 |
| X32–X34 | netem（只在 DC 入方向，u32 只匹配 `src SG/32 sport 9000`）：delay50（50±5 ms）、loss05（0.5%）、rate20（20 Mbit/s），PM | dual-trust-adaptive | 3 × 5 = 15 |

- dual-trust-adaptive 和 repeat3 在 PM、HET、SH 场景下的数据来自确认性条件，不重复跑；HET 下的 static-round-robin 同样取自 K05（X07 和 K05 完全相同，已删除，ID 保留不用，S2-D17）。
- netem 需要先审查 netem 脚本（提交计划第 8 步）。当前编排程序里没有 tc/netem 的实现，X32–X34 和它们的 pilot 在代码里直接拒绝运行；实现提交审查、并经审查改动源码之后才能解除（A4）。

### 4.5 CP1 拓扑（描述性，最后做）
DC 跑 Sender、Coordinator、Receiver 和 NATS；cp2 跑 4 个 agent。条件为 NORM 和 PM，dual-trust-adaptive，F 组，各 5 次。NATS 的新监听端口必须开 TLS 和认证，secret 只放在 600 权限的文件里，ufw 只允许 cp2 的地址，测试结束后撤销，并确认流量走 `capstone-demo-mtu-routes.service` 那条路由。**方案和脚本审查通过之前，不在任何服务器上开放端口。** 这部分不进入任何假设检验。T01、T02 在代码里直接拒绝运行，直到实现提交审查；CP1 拓扑的 pilot 随实现一起注册（B10）。

### 4.6 总量

| 组 | 次数 |
|---|---|
| 确认性 | 200 |
| 衔接 | 10 |
| 规模扫描 | 35 |
| 描述性 | 170（含 netem 15） |
| CP1 拓扑 | 10 |
| pilot（不进分析） | 62（注册在 pilots.csv） |
| **合计** | **约 487**（plan.csv 425 行） |

**不预先压缩，全部保留**（审查者决定）。**预先写好的削减规则**：
1. 确认性条件（K01–K12）永远不削减，并且最先跑。
2. 时间不够时，只允许按以下顺序削减：(a) X17–X30 中的 cp1-fixed 部分（−35）；(b) X02–X16 中的 SH 场景（−25；X07 已删除，不影响这一项）；(c) X31 SLOW3（−5）。衔接条件、规模扫描、netem、CP1 拓扑都是 CP1 的承诺，**不削减**；X01 也不削减。
3. 每次削减都记为偏差，写明时间、原因和被削减的条件；已经跑完的运行一律保留。

## 5. 假设

### 5.1 确认性比较（一个 Holm 族，共 4 个比较，α = 0.05）

- **H3a′（repeat3 的预登记复制）**：K01 对 K02，SH 场景中 on-off agent 被隔离的比例。
  - 披露：正式实验的 C10 已经观察到 repeat3 隔离 on-off agent 20/20，所以 H3a′ 是**在新种子上的预登记复制**，不是新发现（S2-D9）。
  - 检验：双侧 Fisher 精确检验。
  - 综合判定：SUPPORTED 必须同时满足：(i) Holm 校正后 p < 0.05；(ii) 比例差（K01 − K02）的 Newcombe 95% 区间不含 0，且方向为 repeat3 更高（机制预测）；(iii) 比例差 ≥ 0.50（审查者已同意），用有理数精确比较（A10：19/20 − 9/20 在浮点下是 0.49999999999999994）。
  - 另加性质判定 **P-H3a′-F1**（和正式 H3a 的 F1 条款写法一致，不进 Holm 族）：K01 中 on-off agent 在 20/20 次运行中都被隔离，报告 Clopper-Pearson 95% 区间（20/20 时下界 0.832）。
- **H2b′（主指标：完成时间）**：K04（dual-trust-adaptive）对 K05（static-round-robin），HET 场景。
  - 双侧置换 Mann-Whitney U，加中位数差的 bootstrap 95% CI。
  - 工程阈值 = K05 完成时间中位数的 10%。
  - FAIL 的运行按预算值计入。
- **H2b″（次要指标：重传比例）**：SH 场景，重传比例 = 重传字节 / 文件大小（第 7.1 节）。包含两个比较：
  - H2b″-a：K01（repeat3）对 K02（adaptive）；
  - H2b″-b：K03（fixed）对 K02（adaptive）。
  - 阈值：差 ≥ 1 个百分点。
  - 方向预测（基于机制，在看到 S2 数据之前写下）：两者都低于 adaptive，因为它们会隔离 on-off agent。检验仍为双侧。
- **综合判定**（H2b′、H2b″ 沿用正式规则）：SUPPORTED 必须同时满足 (i) Holm 校正后 p < 0.05；(ii) bootstrap 95% 区间不含 0；(iii) |Δ| 达到工程阈值。H2b′ 双侧，报告观察到的方向；H2b″ 的 (ii)(iii) 两侧都接受，并另外报告观察到的方向是否和预测一致。
- 缺失的 p 值按 1 计入并标注。所有显著性判断都用严格不等号。

### 5.2 确认性性质（repeat3 在所有场景下不破坏正式性质；每个条件单独判定，不进 Holm 族）

| ID | 条件 | 每次运行都必须满足 |
|---|---|---|
| P-PM | K06 | 最终完整性（输出 SHA-256 等于源文件）；恶意 agent 被隔离且没有诚实 agent 被隔离（F1 = 1，和正式 H1 的判定相同） |
| P-TEMP | K07 | 受故障的 agent ΔS = 0 且从未被隔离（和正式 H2a 的判定相同）。**故障生效检查**（照 S1）：每次运行记录受故障 agent 在窗口内的超时次数；≥ 1 次为"生效"，0 次为"不生效"，次数未知时为"未知"（B12）。不生效的运行照样保留，但在结果里单独报告生效和不生效的运行数，以及仅在生效运行上的判定 |
| P-SH | K01 | 最终完整性；3 个诚实 agent（normal-agent 和两个 `intermittently_unavailable` 的网络 agent，都算诚实）都没有被隔离；两个受故障的诚实 agent ΔS = 0（和正式 H3a 的 FPR 和 ΔS 条款相同；F1 条款由 P-H3a′-F1 和 H3a′ 检验）。**先决条件**：照正式写法，每次运行都检查决策 trace 中是否出现 shared_network_degraded；没有出现的运行仍是有效数据，比例单独报告 |
| P-HET | K08 | 最终完整性；慢 agent 和其他诚实 agent 都没有被隔离；所有诚实 agent ΔS = 0 |
| P-ATK | K09–K12 | 四个条款，**逐条款报告**，某一条失败不掩盖其他条款：(a) 最终完整性；(b) 没有诚实 agent 被隔离，且诚实 agent ΔS = 0；(c) **检测**：注入日志里的注入都被 Receiver 拒收或被 Coordinator 判为无效回执。判定（A8）：只要有一次注入被漏检（missed）即判不满足，不论其他注入能否判定；只有被接受的结果（`completed`）才算漏检；撞上 `write_failed`、没有结果事件、上传出错（`failed`）、迟到被忽略、重复被忽略等不知道 Receiver 判定的情况都记为无法判定，按原因单独计数并报告（F3）；一次运行的全部注入都无法判定时，(c) 判为"不可评估"并单独列出，不算满足；fault-log 记录缺少 chunk 或 attempt 时分析报错；(d) **隔离**：发起攻击的 agent 被隔离 |

**P-ATK 的预期机制（锁定前写下，基于本机用真实 Sender、Receiver 和 scheduler 的测试，S2-PLAN §14 第 19 条）**：

| 场景 | Receiver 原因 | Coordinator 记成的证据 | 证据是否 authenticated | repeat3 下的隔离途径 | 预期隔离前所需的攻击任务数 |
|---|---|---|---|---|---|
| STC（K09） | `hash_mismatch` | hash | 是 | adaptive 两条件规则（≥ 2 条安全证据，且 suspicion ≥ 0.58；第一次失败后 suspicion 已是 0.67） | 2 |
| STB（K10） | `unknown_session` | invalid_receipt | **否** | 同上；repeat3 的 3 次认证失败门**不可能**触发，因为它只计 authenticated 证据 | 2 |
| MDT-o（K11） | `invalid_hmac` | metadata | 是 | adaptive 两条件规则 | 2 |
| RPL（K12） | `accepted`（幂等重复） | invalid_receipt | **否** | adaptive 两条件规则；repeat3 门不可能触发 | 3（第一个任务还没有可重放的对象，正常上传，不记为注入） |

- 所以 K09–K12 中的隔离预期都来自 **adaptive 两条件规则**，而不是 repeat3 门。这一点在报告中如实说明：P-ATK 检验的是"repeat3 版本仍然能抓到这些攻击"，不是"repeat3 门抓到了这些攻击"。
- 任务数足够：64 MiB 有 256 块、4 个 agent，攻击 agent 在初始批次里就会拿到任务，每次运行在隔离前通常都能完成 2–3 个攻击任务。如果某次运行中攻击 agent 拿到的任务少于预期所需数量，(d) 仍按判定规则判为失败，同时报告它拿到的任务数。
- 隔离冷却（30 s）结束后进入 probation，再出现一次安全失败就会回到隔离；这不影响 (d) 的判定（只要求至少被隔离一次）。
- **每次运行都记录触发隔离的规则**（从隔离状态转换的 reason 读取：`adaptive_security_evidence_threshold` = adaptive 两条件，`authenticated_repeated_security_failures` = repeat3 门，其他原因原样记录），描述性报告。报告中如实说明 repeat3 门只计已认证的安全证据。这一记录适用于所有出现隔离的条件，不只 P-ATK。

- **多条款的合并规则（F4）**：P-PM、P-TEMP、P-SH、P-HET、P-ATK 的每次运行，任何条款为不满足 → 这次运行判不满足；没有不满足、但有条款不可评估 → 这次运行不可评估（单独列出，不计入 k/n）；全部满足 → 满足。不可评估的条款不能掩盖另一个确定的失败。P-SH 的 shared_network_degraded 是先决条件，不是条款。
- 判定：所有运行都满足，才判 SUPPORTED。另外报告 Clopper-Pearson 95% 区间（20/20 时下界为 0.832，10/10 时为 0.692）。
- 和正式实验一样：任何一次运行失败，都保留在数据里，不重跑也不替换。

### 5.3 描述性和探索性（不做检验）
- X01：greedy-round-robin 对 static-round-robin 和 adaptive，HET 场景，用于分析"自适应带来的好处中，有多少来自简单的拉取式分配"。H2b′ 的结论要结合 X01 来写。
- X02–X16：CP1 四种模式（以及 verification-only、cp1-additive）在 PM、HET、SH 下的完成时间、F1、FPR（两种定义）、重传比例、隔离延迟。
  - cp1-additive 对 dual-trust-adaptive 比的是"CP1 提出的评分"和"正式 build 的评分"这两个整体，不是只差一个因素的消融。
  - cp1-fixed 的隔离在实际效果上是整个 session 内永久的（S2-D6）。
- X17–X30：各类攻击的检测率（以事件为单位，Clopper-Pearson 区间）、Receiver 实际给出的拒收原因、Coordinator 记成的证据类别、隔离延迟。
- 衔接、规模扫描、netem、SLOW3、CP1 拓扑：第 7 节的全部指标，报告中位数和 IQR。
- 探索性：R3（β = 1/3）只用合成序列和 pilot 数据，不属于确认性家族。

## 6. 和正式实验的关系
- K02 是正式 C08 在新种子上的复制；K03（SH 场景下的正式 fixed 模式）在正式实验中没有对应条件；K06 是 C03 的 repeat3 版本；K07 是 C07 的 repeat3 版本。S2 和正式实验的数据**不合并**，只并列报告。
- S2 的 Holm 族独立于正式实验（正式族 3 个比较，S1 族 1 个比较）。

## 7. 指标定义

### 7.1 主要指标
- **完成时间**：同正式（第一次派单 → 第一次已验证的最终事件）。
- **重传字节**：所有"同一个块第一次派单之后的派单"（attempt ≥ 2）的块字节数之和，从 events.jsonl 的 assignment 事件计算。分为两个值：
  - **确认性值（H2b″ 使用）**：去掉由 Receiver `write_failed`（存储失败，第 7.3 节）直接引起的重派之后的重传字节。判定方法：一次派单如果紧接在同一个块上一次结果为 `status=rejected, reason=write_failed` 之后，它的字节不计入。理由：`write_failed` 来自 Receiver 的并发写上限，和调度策略无关，计入只会增加噪声（审查者决定）。
  - **描述性值**：包含 `write_failed` 引起的重派的总值，同时报告，并照第 7.3 节核对"requeue = 超时 + `write_failed` 拒收"。
  - **一致性检查**（A7，代替 v0.2.2 的断言）：对每个 `write_failed` 结果（块 c，attempt a）：
    1. 它之前必须有 (c, a) 的派单（G8），并且不能有块 c 的、attempt 大于 a 的派单；
    2. 它之后块 c 的下一次派单（如果有）必须是 attempt a+1，这次派单记为"`write_failed` 直接引起的重派"；
    3. 没有被重派的 `write_failed`：之后不能再有块 c 的任何派单，并且这次运行没有已验证的最终事件（运行已结束）；这种情况单独计数并报告。已验证的运行中所有块都已完成，所以那里出现没有重派的 `write_failed`（包括 attempt = 8）一律报错（G8）。
    违反任何一条，分析报错并停止（`S2AnalysisError`），不静默处理，也不会被当成"不可评估"。
- **重传比例** = 重传字节 / 文件大小（CP1 §3.15.2）。文件大小取 run.json 的 `file_size_mb`（FAIL 运行也一样；和 final 事件的字节数不一致时报错，B12；取不到时报错，不退回其他来源，G8）。H2b″ 中 FAIL 运行以实测的重传比例计入（不像完成时间那样按预算值计入）。
- **verified throughput** = 被接受的字节 / 完成时间（CP1 §3.15.2）。

### 7.2 FPR（两种定义，S2-D8）
- **确认性 FPR** = 诚实 agent-run 中曾被隔离（quarantined 状态转换）的比例。和正式实验相同。
- **CP1 FPR（描述性）** = 诚实 agent-run 中曾"penalty ≥ suspicious_penalty（3）、被降优先级、或被隔离"的比例（CP1 §3.15.2 "suspicious or quarantined"）。
- **被降优先级的诚实 agent-run 数**（描述性）。
- 每个 S2 条件都报告这三项。正式实验按两种定义的对照表见 S2-PLAN §14 第 14 条。

### 7.3 Receiver 存储失败（`write_failed`）
正式 build 的 Receiver 默认最多同时写 4 个块，而 agent 一共有 8 个 worker。超出的上传会收到带签名回执的 `write_failed`。scheduler 把带有效回执的 `write_failed` 当作 Receiver 存储失败处理：只重派这个块（requeue），**不计入 agent 的任何证据**，不影响 S、O、penalty，也不影响 cp1-fixed 的 R。每个条件都报告 `write_failed` 次数，并核对"requeue = 超时 + `write_failed` 拒收"。

### 7.4 其他
- **检测率** = 检测到的注入事件 /（检测到 + 漏检）（v0.3.1，F3；取代 v0.3 的"全部注入 − 撞上 `write_failed` 的注入"）。"检测到"指该次结果被 Receiver 拒收，或被 Coordinator 判为无效回执；"漏检"只指结果被接受（`completed`）。其余情况（撞上 `write_failed`、没有结果事件、上传出错、迟到被忽略、重复被忽略、其他被忽略）都不知道 Receiver 的判定，记为"无法判定"，按原因分别报告，不进分母，和条款 (c) 的口径一致。脚注：CP1 §3.15.2 的公式写反了，是笔误。
- 隔离延迟（第一次安全失败 → 隔离状态转换）、重新分配成功率、对同一个失败 agent 的重复请求次数、诚实 agent 的 ΔS 和最低 O、超时和 requeue 次数、运行内 BLAKE3 时间占比（`receiver_chunk_hash_ns` / 完成时间）、CPU 和内存（取自编排程序的 guard 指标）。
- 所有连续指标都报告中位数、IQR 和 bootstrap 95% CI。

### 7.5 运行的选取和输入检查（A1、A6）
- 每个检验和汇总都按 condition_id（run_id 前缀 `S2-<条件>-`）选取运行，不按 scenario/mode/variant。分析配置内嵌条件表（每个条件的标签、预算类别、预期次数；netem 和 CP1 拓扑为 0，因为尚未实现）。
- 以下任何一种情况都使分析停止（`S2AnalysisError`，不写输出）：输入里有 pilot（`S2-PILOT-*`）或条件表以外的运行；运行的 scenario/mode/variant 和它的条件不符；某个条件的有效运行数不等于预期次数（INCOMPLETE 运行照常报告但不计数，未解决的 INCOMPLETE 会使分析停止）；运行的预算不等于其类别的锁定预算；HET 运行的令牌桶速率不等于锁定速率；`write_failed` 一致性检查失败；fault-log 记录不完整。
- 没有数据的条件在条件汇总中标为"缺失"。
- HET 不可执行时（锁定附录 `het_executable` 为 false，§9），所有 HET 条件的预期次数为 0，H2b′、P-HET 和 X01 报告为"未能执行"（H2b′ 在 Holm 族中按缺失 p 值记为 1，族的大小不变）。`het_executable` 未填写时分析拒绝运行。

## 8. 统计方法
- 两组比较：双侧置换 Mann-Whitney U（中位秩，100000 次标签置换，p = (count + 1) / (B + 1)），和正式相同。
- 比例比较：双侧 Fisher 精确检验；差值区间用 Newcombe 方法。
- 中位数差：bootstrap，10000 次。
- 多重比较：Holm（4 个比较的固定族）。
- **分析随机种子 26110201**（不复用正式的 24018566）。
- 敏感性分析（不进 Holm 族）：去掉 FAIL 运行；去掉首个任务丢失的运行（同正式）。
- 阈值比较（A10）：H3a′ 的比例差阈值用有理数精确比较。其他阈值（H2b′ 的 10% 中位数、H2b″ 的 1 个百分点）比较的是连续实测值的中位数差，用浮点比较，和正式实验相同；Holm 校正后的 p 和 α 用严格不等号比较，和正式实验相同。

## 9. 种子、pilot 和运行顺序
- **运行种子**：`26110000 + rep·1000`（rep 1..20，即 26111000–26130000）。agent 种子为运行种子 +1..+8。
- **pilot 种子**：pilot i 的种子为 `26100000 + 10·i`（i = 1..62，26100010–26100620），各 pilot 的 agent 种子（+1..+8）互不重叠。pilots.csv 按 fixture 分组列出（64 MiB → 256 MiB → 1 GiB），组内按序号；pilot 按 fixture 分批执行，序号是身份，不是运行顺序（G6）。
- 生成器里加断言，确认和所有已占用的种子区间不重叠：正式和 S1 24019566–24038570（含 +1..+4）、正式基础种子和 `config/experiments/*` 的 provenance 计划 24018566–24018585、`config/experiments/*` 的 campaign 种子 24019566–24023570、正式 pilot 99000001–99000010（含 +1..+4）、锁定前 DC 上 1 GiB 诊断 smoke 的 agent 种子 26100001–26100004；并断言 plan 种子和 pilot 种子（都含 agent 种子）互不重叠。
- **pilot（锁定之后、S2 运行之前，数据不进分析）**：
  1. **HET 限速标定**：
     - "单块耗时"定义为 agent 自报的 `duration_ms`（下载加上传），只取 completed 结果。
     - 令牌桶 R 的候选值（burst B = 一个块，262144 B）共 9 档：2097152、1572864、1048576、786432、720896、655360、524288、393216、262144 B/s，每档跑 2 次 HET（dual-trust-adaptive），共 18 个标定 pilot（v0.3.1 新增的 5 档是 pilot 53–62，F1）。估算见 S2-PLAN §16：没有一档能同时满足"约 4 倍"和 p95 < 1 s，lease 约束下最多约 2 倍。
     - 选 R 的规则：慢 agent 单块耗时（agent 自报 `duration_ms`）中位数尽量接近正常 agent 中位数的 4 倍，**同时**满足两个 lease 约束，这两个约束按 **Coordinator 观察到的"派单到结果"时间**、以 HET 的 2 s lease 检查（lease 是按这个时间算的）：慢 agent 的派单到结果时间 p95 < lease 的 50%（1 s），且慢 agent 的 lease 超时次数为 0。
     - 两者冲突时以 lease 约束为准，记录实际达到的倍数。具体为：在满足 lease 约束的档中取比例与 4 最接近的一档（同样接近时取较高的速率）；没有一档达到 4 倍时，这就是满足 lease 约束的最慢一档。
     - 标定 pilot 出现 FAIL（包括超预算）时，该档判为不合格，不重跑（F1）。INCOMPLETE 按常规的重试规则处理。
     - 审查者已同意（2026-11-04）：预计选中的档约为正常 agent 的 1.7–1.8 倍，而不是原定的 4 倍，报告中如实写明数值和原因（S2-PLAN §16）。
     - **兜底（F1，S2-D19）**：连最快的一档都不满足 lease 约束时，HET 不可执行：锁定附录写 `het_executable: false`，HET 条件（K04、K05、K08、X01，以及 X02–X16 中的 HET 格）不运行，H2b′ 判为"未能执行"并如实报告。**锁定之后不再增加候选。**
     - 完成结果必须带 `duration_ms` 且 > 0，否则提案报错（G1）。
     - 提案命令 `sg_reconcile.py s2-het-rate-proposal`（B9）读入 8 次标定 pilot，按上述规则自动给出速率（p95 用最近秩法；多个候选与 4 倍同样接近时取较高的速率；没有候选满足 lease 约束时不给出提案，由审查者决定新的候选值）。
     - 选定的 R、实际倍数、p95、超时次数和提案的 SHA-256 写进锁定附录 `S2-LOCKED-PARAMETERS.json` 的对应字段（在 HET 预算 pilot 之前写入），之后不再改（S2-D11）。附录 `status` 为 `locked` 时，编排程序要求所有字段都已填写（G2）。HET 预算 pilot 和所有 HET 运行都用这个速率，编排程序和分析都会核对（A6）。
  2. **预算**：每个配置类别各跑 3 次，按 `ceil(max 完成时间 × 3 / 10) × 10` s 推导。
     - **HET 类别**：dual-trust-adaptive 和 static-round-robin 各 3 次，按两者合并后的最大值推导（static-round-robin 不会把慢 agent 的块转给别人，完成时间更长）；greedy-round-robin（X01）也用这个预算。
     - 其他类别：G01–G07 各自一类；netem 三个剖面各自一类；TEMP（S1 时间表）一类；中心点沿用正式的 60 s。
     - 1 GiB 的时长和所有预算都以 pilot 为准，不用第 10 节的估计值。
     - pilot 自身的预算按 pilot 类别填在 pilot profile 里（B8），例如 G02、G05 可以给得比中心点长，避免 pilot 超时、推导不出这一类的预算。
     - 推导出的预算经审查后写进锁定附录，附录的 `status` 改为 `locked`，之后才能运行 plan 中的行。
  3. 上一版 fixture 和 manifest 的生成核对（两边独立生成，比对 SHA-256）。
  4. **Linux 核对**（B15）：1 次 STC（`stc-check`）、1 次 STB（`stb-check`），检查上一版 manifest 的 `file_version` 是否为字符串 "0"、`session_id` 的键名、冻结版 agent 是否有 `-slow`。**预先规定的处理（G5）**：
     - `file_version` 表示的是版本 0、只是格式不同（例如整数 0），或 `session_id` 的键名不同：编排程序的核对按实际格式修正，修正提交审查并记为偏差，之后才运行 STB 条件（K10、X19、X20）；修正之前这些条件不运行。
     - 上一版 manifest 根本不是版本 0：STB 条件不运行，并如实报告。
     - 冻结版 agent 没有 `-slow`：X31（SLOW3）不运行，并如实报告。
     - `stc-check` 中攻击 agent 读不到上一版 fixture 或注入日志为空：STC 条件（K09、X17、X18）不运行，并如实报告。
     - 不在锁定后为这些问题改写任何判定规则。
  5. netem 的 9 个 pilot 已注册，但和 X32–X34 一样在代码里拒绝运行。
- **运行顺序**（审查者决定）：**确认性（K01–K12）→ 衔接（B01–B02）→ 规模扫描（G01–G07，1 GiB 放在最后）→ 描述性（X01–X31）→ netem（X32–X34）→ CP1 拓扑**。
  - netem 要先审查 netem 脚本，CP1 拓扑要先审查方案和脚本，审查通过之前这两部分不运行。
  - 排序键（A5）：phase → fixture 组（按文件大小：64 MiB → 256 MiB → 1 GiB，所以 G02 放在最后）→ 组内用 SHA256-sort（盐 `26110201-S2\n` 加 run_id）。一个 SG 批次只服务一个 fixture，同一 phase 内同一 fixture 的行是连续的一块。pilot 批次也按 fixture 分组。
  - 每个批次 ≤ 4 h（SG 批次寿命限制）。

## 10. 预计时长
- 每次运行的估计（含门控、启动和收尾，pilot 后校准）：
  - 64 MiB：约 75 s；
  - HET：约 100 s；
  - netem：约 110 s；
  - 256 MiB：约 110 s；
  - 1 GiB（SG→DC，约 36 Mbit/s，加上 Receiver ledger 成本和最终哈希）：约 330 s；
  - 64 KiB chunk：约 60 s。
- 合计：约 420 × 75 s + 40 × 100 s + 15 × 110 s + 5 × 110 s + 5 × 330 s + pilot ≈ 10.5 h；乘 1.5 的余量，**约 16 h 的 DC 机时**，分 5 个以上批次。时间不够时按第 4.6 节的削减规则处理。
- 以上都是估计。1 GiB 的估计（约 330 s）是按 SG→DC 拓扑和 S 组写的，DC 本机拓扑测得约 165 s，但 SG→DC 的带宽更低，**pilot 之后更新**。

## 11. 磁盘预算

| 项 | DC（约 10 GB 可用） | SG（约 14 GB 可用） |
|---|---|---|
| 64 MiB fixture（两个版本） | 128 MiB，常驻 | 128 MiB |
| 256 MiB fixture | 只在 G01 期间 | 同左 |
| 1 GiB fixture | 只在 G02 期间（1 GiB） | 1 GiB |
| 每次运行的 received.bin | 等于文件大小；run.json 读回后含有和文件一致的 SHA-256 时才删除（A13） | — |
| JetStream store（`nats-data`） | 每次运行后删除（A13） | — |
| 证据（约 2.8 MB/次） | 约 1.3 GB | — |

- G02 期间 DC 的峰值约为 1 GiB fixture + 1 GiB received + 证据，约 3.5 GB。
- 编排程序加闸门：运行前（复制 payload 之前）剩余空间 < 4 GiB 时判 INCOMPLETE 并写停批标记；executor 启动时再检查一次，这次把已复制的 payload 大小加回，门槛仍是运行前的 4 GiB（A14、G4）。
- executor 在写 run.json 之后、写 orchestration.json 之前退出时（`effective_outcome` 为空），finalize 判 INCOMPLETE 并写停批标记（G3）。
- payload 的删除（A13）：source.bin 和 received.bin 只有在 run.json 读回后含有非空、且和文件一致的 SHA-256 时才删除；SHA-256 计算失败时文件保留。删除出错（`OSError`、`ValueError`）只记录在 orchestration.json 的 `payloads_kept`，不抛出，orchestration.json 和 mapping 照常更新；SIGTERM 引起的中断照常抛出，不被吞掉（G3）。
- netem 绝不在 SG 上做；SG 是生产 BGP 路由器，绝不重启 BIRD。

## 12. 公开偏差和披露

| ID | 内容 | 理由 |
|---|---|---|
| S2-D1 | SUT 是 S2 分支（91402b2 加上默认关闭的 S2 改动），不是 91402b2 本身 | H2b′ 需要 static-round-robin，HET 需要令牌桶。默认值下行为一致的证据见第 1 节 |
| S2-D2 | 单接收端异步收尾和有上限的轮询（移植自阶段二的 1247469），只在 S 组使用 | 1 GiB 时同步的最终哈希紧贴 2 s lease（本机 1969 ms）。fail-closed：超限、不可达、签名不对都判失败。轮询间隔从 50 ms 起步、翻倍到 1 s（B4）。确认上限 = 60 s + 文件大小 × 3 / 20 MiB/s，64 MiB 时为 69.6 s，大于中心点的 60 s 预算，所以中心点上起作用的是运行预算。Receiver 写 ledger 失败时在释放锁之前撤回已验证标记（B5） |
| S2-D3 | checkpoint 节流，间隔固定为 1 s，只在 S 组使用 | 正式 build 每个事件都写一次完整 checkpoint，成本是 O(N²)，1 GiB 时压垮 lease。节流只影响崩溃后能恢复到多新的状态；**S2 不测崩溃恢复**。节流只在正常结束时强制写入，预算超时被杀或 SIGTERM 时 checkpoint 可能落后；分析不使用 checkpoint，也不使用 `checkpoint_saved` 的数量（B7） |
| S2-D4 | `-dispatch-saturation-break`，只在 S 组使用 | 正式 build 每轮主循环对每个到期块都完整选一次 agent，成本 O(剩余块数)，DC 上 1 GiB 开头排队约 1.8 s、超时 115–137 次。逐轮等价测试中唯一的差别是 `LastDecisionTrace`。B6 的核对：`main.go` 中 `maxInFlight` 检查和 `publishTask` 之间没有 `continue`；调度器里不进 JSON 的状态只有三个在 S2 中为空的指针和 provenance 专用的一个布尔值，没有随机数生成器，所以用 JSON 克隆状态的逐轮对照覆盖了全部相关状态 |
| S2-D5 | 规模扫描全部用 S 组，并加衔接条件；块数 ≤ 4096 | 规模扫描内部只差被扫描的那个因素。Receiver ledger 每块重写，成本是 O(N²)（DC 1 GiB 时单块耗时从 17 ms 涨到约 260 ms），已列为局限和 future work |
| S2-D6 | 四个新模式的定义，以及补充 CP1 没有规定的部分 | 见第 3 节和 S2-PLAN §15。cp1-fixed：R 不恢复，冷却后重新评估（实际效果是永久隔离）；丢弃任务在 Coordinator 那里只表现为超时，所以 CP1 的 −0.20 用不到；metadata 篡改按 −0.35；P 的先验值为 0.5；没有 exploration、probation 和 shared-network 冷却。超时之后才到达的结果先按超时扣 0.10、再按 stale 扣 0.15（B1，集成测试固定了这一映射）；正式 fixed 模式的 penalty 计数和 `Suspicious` 标志、S/O 的证据更新仍会运行，但不参与 cp1-fixed 的任何决策（所以 cp1-fixed 条件下"CP1 FPR"里的 penalty 一项反映的是正式计数，只作描述）。cp1-additive：只有 `I × (0.40·S + 0.15·O + 0.45·P)`，S、O 取原始值（B2），没有其他乘数。round-robin 两个模式用调度器自己的可用性准入（`AvailabilityAdmits`，A11），不用任何 trust 规则（operational cooldown、隔离、probation、避让列表） |
| S2-D7 | Receiver 沿用默认的 `-max-concurrent-writes 4`；`write_failed` 重派不计入 agent 证据 | 和正式实验一致；机制见第 7.3 节。G7 披露：令牌桶放进流式路径之后（B3），慢 agent 读 body 时一直占着 Receiver 的写入名额（准入在读 body 之前，名额 4 个，8 个 worker 竞争），占用时间约为正常 agent 的比例倍数，所以其他诚实 agent 的 `write_failed` 会增加，static-round-robin 可能比 adaptive 增加得更多。这比较接近真实情况，不改代码；K04、K05、X01 按 agent 报告 `write_failed` 次数，H2b′ 的讨论会用到 |
| S2-D8 | FPR 有两种定义；检测率 = 检测到的 / 注入的 | 确认性定义和正式实验一致；CP1 的定义作为描述性指标；CP1 的检测率公式是笔误 |
| S2-D9 | 披露：正式 C10 已观察到 repeat3 隔离 on-off 20/20 | H3a′ 是在新种子上的预登记复制 |
| S2-D10 | 披露：锁定之前，在 DC 本机拓扑上跑过 1 GiB 单接收端测试（D、E 两组各 3 次）；按 CP1 定义补算的正式 FPR 表也是在锁定之前算的 | 用于设计 S 组和发现 O(N²) 问题，不属于 S2 数据，不进入任何分析 |
| S2-D11 | 慢 agent 的限速幅度在 pilot 中按"单块耗时约为正常 agent 4 倍"的规则确定，之后不再改 | 审查者在阶段 0 的决定。令牌桶作用在流式路径上（B3），由该 agent 的两个 worker 共用，R 是这个 agent 的总速率；慢 agent 因此更长时间地占用 Receiver 写入名额（G7，见 S2-D7）。按 S2-PLAN §16 的估算，lease 约束下慢 agent 最多约为正常 agent 的 2 倍，达不到 4 倍（S2-D19） |
| S2-D12 | 披露：正式 scheduler 在两次运行之间不可复现（`DueTasks` 按 map 顺序派发和处理超时，EWMA 的结果依赖顺序）；exploration 的节奏由每轮等待的块数决定 | 可复现性只能在统计意义上成立。S2 不修改这一点（修改会破坏和正式实验的可比性） |
| S2-D13 | CP1 依据版本为 2026-08-11 提交版 | 用户确认。阶段 0 曾用过旧版文本，§11 对照表已按新版重写 |
| S2-D14 | TEMP（K07）采用 S1（code-v5）的时间表：Coordinator 在锚点 + 5 s 定时启动，故障窗口在锚点 + 9 s 开始；每次运行做故障生效检查（受故障 agent 窗口内超时 ≥ 1），不生效的运行保留并单独报告 | 正式时间表下 TEMP 的故障窗口在受故障 agent 拿到第一个任务之前就结束了，60 次运行中 0 次超时，H2a 等于没测（正式偏差 D9，S1 因此复跑） |
| S2-D15 | 披露：P-ATK 的预期隔离机制是锁定前在本机测试得到的（第 5.2 节） | 审查者要求在锁定前写明预期，避免事后解释 |
| S2-D17 | 删除 X07（HET, static-round-robin, full），它和确认性条件 K05 完全相同，种子也相同；HET 下 static-round-robin 的描述性数据取自 K05。plan 由 430 行变为 425 行 | 锁定前审查意见 A1：按标签选运行时 X07 会让 H2b′ 的对照组多出 5 次伪重复。分析改为按 condition_id 选运行 |
| S2-D18 | BLAKE3 vs SHA-256 benchmark 的测法在初步运行后按审查意见 B13 改进（`105de11`）：结果写进全局变量；加入缓冲区大于末级缓存、轮换偏移的测法；BLAKE3 和 SHA-256 在同一进程中交错执行；加入和 Receiver 相同的 `blake3.New()` + `io.Copy`（32 KiB 写入）测法；断言纯 Go 路径明显更慢 | 初步结果（`6f684f5`）和预期相反：DC 上 BLAKE3 默认路径约 647 MiB/s，SHA-256 约 127 MiB/s。初步结果保留：DC 的两份报告（其中 07:14 那份 SHA-256 `4359fc88…`）；SG 的报告文件已删除，只剩屏幕输出（SHA-256 `5fd44d06…`），SG 的数字以 v2 为准，v1 只作为初步结果提一句 |
| S2-D19 | HET 的"约 4 倍"在 lease 约束下达不到：候选扩为 9 档（2 MiB/s 到 256 KiB/s）；取满足 lease 约束的、与 4 倍最接近的一档（实际上是最慢的合格档），记录实际倍数；标定 pilot FAIL 的档判为不合格、不重跑；没有一档满足时 HET 条件不运行，H2b′ 判为"未能执行"；锁定后不加候选 | 锁定前审查 F1。两个 worker 共用一个令牌桶，每块要等约 2×262144/R；正常 agent 每块约 0.4–0.46 s，4 倍约 1.6–1.8 s，必然违反 p95 < 1 s（估算见 S2-PLAN §16）。预先写死规则，避免锁定后改代码 |
| S2-D16 | lease 按场景设定（PM 和新攻击场景 10 s，其余 2 s），规模扫描中 lease 随 chunk 大小按比例变化（基数 10 s） | 和正式实验一致（PM 10 s，其他 2 s）；新攻击场景和 PM 结构相同。规模扫描中 lease 和 chunk 大小同时变化是**有意的混杂**：WAN 上大块在固定 lease 下必然超时，不按比例放大就会把"超时"混进 chunk 大小的效应；报告中 chunk 大小的效应要和 lease 一起解读 |

## 13. 锁定流程（和正式相同）
**锁定前必须完成并交审查者审查**（审查者决定）：
1. 本预登记的最终版；
2. **S2 分析流水线**：每个假设和性质的判定、两种 FPR、重传比例（确认性值和描述性值）、检测率、Fisher 加 Newcombe、置换 Mann-Whitney、Holm、bootstrap，以及 `hypotheses-s2.json`。全部在锁定前实现，并**用合成数据写单元测试**；
3. **S2 编排程序**：从 code-v5 复制并参数化（提交计划第 6 步）；锁定附录 `S2-LOCKED-PARAMETERS.json` 在 pilot 之后填写并单独审查；
4. **plan.csv**：由生成器产生（含种子不重叠断言）。审查者会**独立重新生成一次并比对 SHA-256**，和正式实验一样。
5. **BLAKE3 vs SHA-256 benchmark 程序**（CP1 O3、第 3.7 节）：独立的 Go 程序，DC 和 SG 上执行（SG 只读、nice 19、单线程、缩短参数约 1 分钟，只写 `/home/shenming`），结果作为描述性证据。测法 v2 见 S2-D18；DC 跑完整版。
   - **v2 结果**（2026-11-04，`105de11`，两边的纯 Go 断言都通过；SG 运行前后 BIRD 都是 Established）。以和 Receiver 相同的 `stream-receiver` 测法为主，中位数 MiB/s：

     | 主机 | CPU 特性 | chunk | BLAKE3（默认路径） | SHA-256 | BLAKE3 / SHA-256 |
     |---|---|---|---|---|---|
     | DC（完整版） | SSE4.1，无 AVX2，无 SHA-NI | 64 KiB / 256 KiB / 1 MiB / 4 MiB | 556 / 580 / 593 / 595 | 122 / 121 / 123 / 122 | 4.6 / 4.8 / 4.8 / 4.9 |
     | SG（缩短版） | AVX2，无 SHA-NI | 256 KiB / 1 MiB | 1212 / 1361 | 208 / 206 | 6.0 / 6.5 |

     DC 没有 AVX2，默认路径和禁用 AVX2 的路径相同（两者结果一致）；纯 Go 路径约为默认路径的 0.57 倍（DC）和 0.16 倍（SG）。两台机器都没有 SHA-NI，Go 的 SHA-256 退回软件实现，这是结果和锁定前预测相反的原因。DC 上 256 KiB 块的 BLAKE3 耗时约 0.43 ms。单线程、内存中、无 I/O，只作描述性证据。
   - 初步结果（v1，`6f684f5`）保留：DC 两份（SHA-256 `fca2d819…`、`4359fc88…`，BLAKE3 默认路径约 647 MiB/s，SHA-256 约 127 MiB/s，和 v2 的 oneshot-hot 一致）；SG 的 v1 报告文件已删除，只剩屏幕输出（`5fd44d06…`），以 v2 为准。v2 报告：DC `42634edb…`，SG `2266e114…`。

锁定记录写入一个新文件 `S2-PREREG-LOCK.md`（不改正式的 `PREREG-LOCK.md`），包含：
- 本文件的最终版本和 SHA-256；
- SUT 提交（`feature/s2-cp1-completion` 的确切 HEAD；当前为 `48e12c3911568b7b80271d6cde9f72dd71ba7b86`）；
- 编排程序：本地 git 仓库 `s2-orchestration`（第一个提交是原样的 code-v5，`7ee82df`；S2 改动在其上；当前为 `4f05fcb526f015513b3db5bbc8d91940b7d358c3`，`S2-SHA256SUMS` 的 SHA-256 为 `91846961…`），`S2-SHA256SUMS` 的 SHA-256，以及离线检查 `s2_check.py` 的结果；`pilots.csv` 的 SHA-256；
- plan.csv 的 SHA-256（425 行）；锁定附录 `S2-LOCKED-PARAMETERS.json` 的最终 SHA-256，以及分析配置中 `s2_locked_parameters` 与它一致的核对；
- 两个 64 MiB fixture 的 key、IV 和 SHA-256（两边独立生成后比对一致），以及 256 MiB、1 GiB fixture 的生成参数和 SHA-256；
- TEMP 所用 S1 时间表的完整参数（从 code-v5 原样复制）；
- 分析代码的提交（含 `hypotheses-s2.json`；当前为 `s2/analysis` 分支的 `f5163ffa0b2a1ccce827ca860d578e5d7aeed7c4`），以及回归核对的结果：改动前后用两套冒烟数据跑正式分析，**24 个输出文件（含图）逐字节相同**（`497f645` 对 `e62e44a`；本轮改动后在新代码上重跑，24 个文件 0 个不同；锁定时在最终的分析提交上再跑一次）；
- DC 和 SG 的系统状态；
- 锁定时间，以及"锁定时不存在任何 S2 正式数据"的声明。

- Go 测试的完整日志（F2），在锁定用的 Go 提交上运行：`go test -count=1 ./internal/scheduler ./internal/receiver ./internal/agent ./cmd/coordinator`、`go test -count=1 -race ./internal/receiver ./internal/scheduler`、`go vet ./...` 和全量 `go test ./...`；分析测试和 `s2_check.py` 的完整输出（`s2_check.py` 跑完全部检查后汇总失败项，G9）。

锁定之后的改动按正式的冻结后规则处理（任何改动都记为新的偏差，并说明时间和理由）。

## 14. 审查状态

**锁定前最后一轮审查的 F1–F5、G1–G9 已在 v0.3.1 中处理**，见文件开头的改动表。审查者只审本轮的增量 patch 和测试日志（F2），通过即锁定。

**锁定前审查（s2-review-6-lock）的 A1–A14、B1–B15 已在 v0.3 中处理**，审查者已确认全部修好。v0.3 的 plan.csv（425 行，`4b2773e7…`）和 pilots.csv（52 个）已由审查者独立重新生成并比对一致。v0.3.1 中 plan.csv 不变（`4b2773e7…`），pilots.csv 因 F1 变为 62 个（`10a27a40…`），需要再比对一次。


**v0.2.1 之后发现的 lease 问题已由审查者决定**（2026-11-04），见文件开头 v0.2.2 的改动表和偏差 S2-D16。

**v0.1 的 8 个问题已全部由审查者决定**（2026-11-04），见文件开头的改动表。

**v0.2 的 4 个待确认事项已由审查者在 v0.2.1 决定**（见文件开头 v0.2.1 的改动表）：
1. P-ATK 的预期机制表（§5.2）：已决定，隔离来自 adaptive 两条件规则，报告中如实说明（v0.2.1 确认点 1）。
2. H2b″ 确认性值中"`write_failed` 直接引起的重派"的判定方法（§7.1）：已决定（v0.2.1 确认点 2），之后按 A7（v0.3）和 G8（v0.3.1）收紧。
3. §4.6 的削减顺序：已决定（v0.2.1 确认点 3）。
4. HET 标定中"单块耗时"的定义和 burst B = 一个块（§9）：已决定（v0.2.1 确认点 4）；候选范围和兜底规则按 F1（v0.3.1）扩充。

**锁定前尚未完成的工作**：
- pilot 之后：HET 速率和各类预算写入锁定附录并审查；
- netem 和 CP1 拓扑的实现（之后单独审查，审查通过前在代码里拒绝运行）。
