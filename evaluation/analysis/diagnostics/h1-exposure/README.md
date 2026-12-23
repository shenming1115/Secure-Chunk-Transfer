# H1 风险核查：persistent-malicious 的 19/20 从何而来，正式 Linux 运行能否重现

**结论：** `docs/repeat3-confirmation-20260923.md` 中各模式的 19/20 来自 4 MiB 短传输下的**暴露不足**：恶意 agent 在传输结束前分到的任务太少（0 或 1 个），没有达到隔离所需的第二次安全失败。在门槛启动的 Linux 冒烟中，4 agent、4 MiB 下 30/30 都被隔离，2 agent 下 6/6 也都被隔离。但 4 MiB 时余量很小（约 60 ms），所以如果正式 Linux 的文件仍是 4 MiB，这种情况**有可能重现**；文件越大，可能性越小。判定标准没有修改，是否处理由你决定。

## 出处

`docs/repeat3-confirmation-20260923.md`：

* 第 70–72 行（结果表）：Persistent malicious 中，verification-only 19/20、fixed 19/20、Dual-Trust v2 19/20、repeat3 v3 20/20；4 MiB，4 个 agent（第 33–34 行的矩阵 `formal-20260923-181215-seed24018566`）。
* 第 120–126 行：“In the 4 MiB persistent-malicious group, two baseline misses had **zero** malicious-Agent assignments, so there was no attack exposure. V2's one miss had one assignment and one rejection, insufficient for its two-failure gate. … these 20/20 versus 19/20 counts are not proof of superior persistent-attack detection conditional on equivalent exposure. The scenario is short …”

也就是说：

* **verification-only 与 fixed 的各 1 次**：恶意 agent 一个任务都没有分到，传输就结束了，没有任何攻击暴露。
* **Dual-Trust v2 的 1 次**：恶意 agent 只分到 1 个任务、被拒收 1 次。v2 的自适应隔离至少需要 2 条安全证据（`MinimumSecurityEvidence = 2`，`internal/scheduler/config.go:111`；`trust.go:341-352`）。第一次拒收后它的 S 低于 0.8，被降为 deprioritized，传输结束前没有再分到任务。
* 无论哪种情况，H1 的 F1 子句都要求恶意 agent 被隔离，所以按预注册的谓词，这样的运行会判为不成立。

## Linux 冒烟（门槛启动，JetStream，`runs.tar.gz`，`output/`）

按 Windows runner 的方式把 persistent-malicious 补足到 4 个 agent（evil-agent、normal-agent、healthy-extra-2、healthy-extra-3；`run-stage5-live-windows.ps1:1221-1222`），4 MiB（16 个分块），每种模式 10 次（`PM_AGENTS=4 PM_MIB=4 ONLY=persistent-malicious tools/make_stage0_runs.sh`）：

| 模式 | 恶意 agent 被隔离 | 诚实 agent 被隔离 | 恶意 agent 分到的任务（中位数 [范围]） | 首次安全失败 → 隔离（中位数） | 完成时间（中位数 [范围]） |
|---|---|---|---|---|---|
| verification-only | 10/10 | 0 | 3 [3, 3] | 25 ms | 0.156 s [0.137, 0.187] |
| verification-driven-fixed | 10/10 | 0 | 3 [3, 3] | 15 ms | 0.149 s [0.122, 0.169] |
| dual-trust-adaptive | 10/10 | 0 | 3 [3, 3] | 24 ms | 0.140 s [0.124, 0.176] |

当前冒烟矩阵中的 2 agent 运行（6 次）也全部被隔离。

## 能否在正式 Linux 运行中重现

* 门槛启动下，coordinator 启动前所有 agent 都已就绪；coordinator 收到各 agent 的下一次心跳（间隔 1 s，各 agent 的心跳相位只差几十毫秒）后开始分配。每个 agent 有 2 个并发槽位，所以只要恶意 agent 在第一轮分配时已经登记，就会同时分到 2 个任务，两次拒收足以满足所有模式的隔离条件。冒烟中它每次都分到 3 个任务，就是这个原因。
* 但余量很小。30 次运行中，恶意 agent 的首个任务最晚在全运行首个分配之后 **58 ms** 才到；而最短的一次 4 MiB 传输从首个分配到完成只用了 **122 ms**。如果某次运行中恶意 agent 的心跳比其他 agent 晚 0.1 s 左右（进程启动慢、机器负载高），16 个分块可能在它分到任务前就已分完。这正是 Windows 中“零分配”的情形（Windows 用固定 sleep 启动，各 agent 的登记时刻差异更大）。v2 只分到 1 个任务的情形同理：恶意 agent 在后期才登记。
* **文件大小决定风险**：传输时长随分块数增长。64 MiB（256 个分块）的传输需要数秒（冒烟中共享网络场景约 10–25 s），登记时差那几十毫秒可以忽略，恶意 agent 必然会分到多个任务；4 MiB 时则只有约 60 ms 的余量。正式 Linux 的文件大小还没定，如果 persistent-malicious 仍沿用 4 MiB，19/20 型的失败有可能重现，其概率取决于正式机器上的进程启动时差，本冒烟无法估计（0/36 次发生）。
* 这些运行在流水线中保持原样：H1 的 F1 子句不成立，判定标准不变。`H1-descriptive` 给出了每种模式下恶意 agent 分到的任务数（以及分到 ≤ 1 个任务的运行数），可以在报告中区分“没有暴露”和“暴露后未隔离”，但不会改变判定。
