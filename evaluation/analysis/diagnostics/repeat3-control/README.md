# 探索性对照：dual-trust-adaptive-repeat3（共享网络场景）

**只做描述，不进入 Holm 家族，也不参与任何确认性判定**（`hypotheses.json` 中的 `X-repeat3-shared`）。

## 能否在冻结版中直接启用

* `91402b2` 中已有这个模式：`cmd/coordinator/main.go:42`（`schedulingModeDualTrustRepeat3 = "dual-trust-adaptive-repeat3"`）、`:99`（`-mode` 的可选值）、`:847-848`（映射到 `scheduler.PolicyDualTrustRepeat3`）。
* **只设 `-mode` 不够**：`internal/scheduler/scheduler.go:253-254` 要求配置中 `enable_authenticated_repeat_gate = true` 且 `policy_version = "dual-trust-v3-authenticated-repeat3"`，否则报错 `repeat3 policy requires its versioned authenticated repeat gate configuration`。
* 所需配置文件已在冻结版中：`config/scheduler.repeat3-candidate.json`（自 `91402b2` 起未改动），正式矩阵也是这样把它与该模式配对的（`scripts/run-formal-matrix.ps1:45`），与 fixed 模式使用 `ablation.fixed-threshold.json` 的方式相同。因此启用它只需要 `-mode dual-trust-adaptive-repeat3 -scheduler-config config/scheduler.repeat3-candidate.json`，**除这个已有的配置文件外，不需要任何改动**。
* 实测核对：coordinator 打印的 loaded-config digest 为 `b44f5c85f04b6938b3c18718ace150e9e3d945b2835aaa6e25741c7d8d8e292b`，与 `docs/repeat3-confirmation-20260923.md` 中 repeat3 的 digest 相同；决策轨迹中的 `policy_version` 为 `dual-trust-v3-authenticated-repeat3`。
* 生成器：`EXTRA_REPEAT3=1`（可与 `ONLY`、`ONLY_MODES` 一起使用）。

## 冒烟（5 次，当前故障计划，`runs.tar.gz`，`output/`）

| | dual-trust-adaptive-repeat3 |
|---|---|
| PASS | 5/5（输出 SHA-256 均等于源文件） |
| on-off 恶意 agent 被隔离 | **5/5**（隔离原因 `authenticated_repeated_security_failures`，在第 3 次被拒收之后） |
| 诚实 agent 被误隔离 | 0 |
| 完成时间（首个分配 → 最终验证） | 中位数 25.1 s [24.1, 29.9] |
| 首次安全失败 → 隔离 | 中位数 2.04 s [1.26, 2.27] |
| 恶意 agent 分到的任务 | 10 [10, 10] |

作为对比，同场景冻结版 dual-trust-adaptive（v2）在冒烟中 0/47 次隔离 on-off agent（`../preregistered-predicates/README.md`）。这些只是冒烟数据，说明该模式能跑通，正式对照需要按计划跑 20 次。
