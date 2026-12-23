# 第五轮 c：空 reason 拼接审查与事件形态

基线：`66fc1ac8255528587fb2cbb084ef47e7e147b58d`。下表行号按该基线记录，使用函数名定位修订后的代码。审查对象是仓库内第一方 Go、JavaScript 与 CJS；生成的 `site/` 是同一前端的发布副本，第三方 vendor 不是本系统的事件、计数或原因标签生产者，且保持原字节。原始 `rg` 命令、退出码及完整结果保存在 `reason-audit-searches.json` 和三个配套日志中。

## 1. 计数、标签与 tooltip 逐处检查

| 位置（基线行号） | 拼接或消费位置 | 空 reason 的处理 / 结论 |
|---|---|---|
| `internal/transferctl/session_model.go:914,916` | `rejected:` / `failed:` 加 `v.Reason` | 本轮缺陷。改为裸状态起步，仅在 reason 非空时追加冒号和原有 reason；不生成原因、不重新分类。 |
| `internal/transferctl/session_model.go:671–672` | PublicSnapshot 重建经过脱敏的 Timeline counter map | 必须同时保留裸 `rejected`、`failed`，且拒绝空冒号后缀，不能把修好的计数在脱敏阶段丢掉。 |
| `internal/transferctl/session_model.go:708–719` | `sessionReason` 的三种结构化前缀 | 已要求 `code != ""`，才返回 `prefix + ":" + code`；空后缀不会进入页面。其余结构化文本按现有脱敏规则处理。 |
| `internal/transferctl/session_model.go:926–930` | Agent evidence key | 不拼冒号；reason 为空时直接使用已记录的 result status。 |
| `internal/transferctl/public_replay.go:215–222` | 静态导出 Timeline counter key | 有后缀时调用 `publicReplayReason`，再通过与 SessionModel 共用的 `sessionResultCountCode`；裸状态走已有 `publicReplayStates` 分支。不是新增发布白名单。 |
| `internal/transferctl/public_replay.go:96–106,167,182,206,228` | 原因及 Agent evidence 的公开字段投影 | 本轮明确保留 Agent evidence 中已存在的裸 `failed`、`rejected`，避免 live 的已记录 status 在静态视图变为 `not_recorded`。单个事件/attempt 的缺失原因同样保留空字符串，前端 `reasonText` 只在展示时显示 `not recorded`；未知的非空原因仍按原有公开投影规则处理。没有推断故障原因，不修改 reasons/PUBLIC_CODES 白名单。 |
| `internal/transferctl/session_model_diagnostics.go:14–18,45–160` | 规则条件、标题和提示 | 规则条件直接比较已有 reason/status，提示是固定、保留不确定措辞的文本，没有 `prefix + reason`。 |
| `internal/transferctl/consoleui/assets/session-view-model.js:20–24` | `reasonText` / `outcome` | 空值展示为 `not recorded`；裸 `failed` / `rejected` 与带原因的计数都映射到同一原有类别，不改数量。 |
| `internal/transferctl/consoleui/assets/session-view-model.js:66` | 事件检索字符串 | 用空格 join；不生成计数键或冒号标签。 |
| `internal/transferctl/consoleui/assets/session.js:310` | Receiver 状态 hover | 只调用 `reasonText`；空值不会显示残缺标签。 |
| `internal/transferctl/consoleui/assets/session.js:345` | 可选 Receiver status 观察提示 | `Receiver /status unavailable: ` 后接 `reasonText`，缺失原因显示 `not recorded`。 |
| `internal/transferctl/consoleui/assets/session.js:392,394` | Agent 转换标记的 aria-label/title | 都调用 `reasonText`；不会出现空后缀。 |
| `internal/transferctl/consoleui/assets/session.js:398` | Agent 转换文字列表 | `status: reasonText(reason)`；空值是明确的 `not recorded`，不会得到 `failed: `。 |
| `internal/transferctl/consoleui/assets/session.js:453–461` | Timeline 类别、图例和 bucket tooltip | 直接消费 SessionModel 的 counter key；tooltip 是 `key count`，没有再拼一个 reason 冒号。裸状态由 `outcome` 正常识别；修正上游即可使 live 和静态前端一致。 |
| `internal/transferctl/consoleui/assets/session.js:472` | Timeline marker tooltip | 使用 `reasonText`，不生成空原因片段。 |
| `internal/transferctl/consoleui/assets/session.js:497` | marker 列表 | 原因单独以 `reasonText` 展示；列表 identity 的冒号分隔项为 sequence/type/timestamp，不是 reason。 |
| `internal/transferctl/consoleui/assets/session.js:539` | Event inspector result 单元格与 title | 单元格仅在 reason 非空时加 ` · reason`；title 使用 `reasonText`。 |
| `internal/transferctl/consoleui/assets/session.js:562` | chunk attempt 结果 | 使用 `reasonText`，没有空尾冒号或伪造原因。 |
| `internal/transferctl/consoleui/assets/session-topology.js:267` | Flow 节点 title | reason 非空时才追加分隔符和 reason。 |
| `internal/transferctl/consoleui/assets/session-topology.js:287` | Flow Agent 详情 | reason 非空时才追加 ` · reason`。 |
| `internal/transferctl/consoleui/assets/session-topology.js:287` | Flow Receiver 详情 | reason 非空时才追加 ` · reason`。 |
| `internal/transferctl/consoleui/assets/session-topology.js:287` | Flow event 详情 | reason 非空时才追加 ` · reason`。 |
| `internal/transferctl/consoleui/assets/session-topology.js:286` | Flow edge tooltip | 只拼有数量的固定类别文字；无 `prefix + reason`。 |
| `internal/transferctl/consoleui/assets/session-topology-model.js:88–89,130` | 回放中途和终点的 Agent evidence | 中途在 reason 为空时使用 `event.status`，无空冒号；终点使用公开快照的现有 evidence map。 |
| `internal/transferctl/consoleui/assets/session-public-replay.js` | 静态数据加载及验证 | 不生产带 reason 后缀的 key 或 label，加载导出后的同一 SessionModel。 |
| `internal/transferctl/consoleui/assets/app.js:143,253,279,331,501–506` | 原有 batch console 展示和搜索 | 143/506 有非空条件；279/331 有占位；253 用分隔点连接已有 decision 字段，后端 `decisionCode` 已对缺失值返回 `unknown`；搜索以空格 join。不是本轮 session counter 路径，字节不改。 |
| `internal/transferctl/source.go:495` | 原有终端事件搜索 | 以空格拼 Type/Status/Reason，无冒号 key 或标签。 |
| `internal/transferctl/source.go:687–689` | 原有终端 `formatMetric` 的 `N/A: reason` | 全仓审查发现的同类展示问题：空 reason 原先可形成 `N/A: `。本轮只在 reason 非空时追加 `: reason`，否则返回裸 `N/A`，并增加测试；不改 Metric、评价结果或证据分类。 |
| `internal/transferctl/render.go:157–158,199,202,216,266–267` | 原有终端 reason 展示 | 157 有非空判断；199 用已有 first(reason,status)；202/216 用 `blank` 占位；266 逐项打印。没有生成 `failed:` counter。 |

### 生产者及其他路径（只读核对，不改变其语义）

| 位置 | 结论与前置条件 |
|---|---|
| `cmd/coordinator/multi.go:205` | `receiver_lane_failed: ` + reason。当前七个生产调用点（504、642、647、663、669、677、878）传入非空固定码；没有来自空上传 reason 的调用。本轮不改 producer。 |
| `internal/scheduler/trust.go:225,228,275` | security/operational 结构化前缀。生产入口 `recordFailure`（scheduler.go:1083–1087）及 `recordTransportFailure`（1098–1106）提供非空原因或明确的现有 fallback；identity mismatch 等其他生产调用也传入非空固定码。本轮不改 trust/scheduler。 |
| `internal/scheduler/trust.go:149` | evidence ID 的 reason 位于多个字段之间，末尾是时间戳；不是以 reason 结尾的 counter/label。 |
| `internal/scheduler/scheduler.go:875` | `receiver rejected: ` + receipt reason。当前 Receiver 的拒绝路径返回非空协议枚举（store/provenance/erasure），与无 Receiver 回执的传输 failed 路径不同。这个 State API 本身没有对所有任意签名空 reason 的输入做字符串格式 guard；不把调用点前置条件说成通用输入校验，也不修改受保护 scheduler。 |
| `cmd/agent/main.go:421` | dead-letter message ID 为 agent:reason:timestamp；末尾不是 reason，也不生成上述 counter/label。 |
| `internal/evaluation/schema.go:273–274` | fault ID + `: ` + reason，外层已要求 reason 非空。 |
| `internal/receiver/store_test.go:331` | 仅测试诊断文字 `chunk N: reason`；不是产品计数/标签或事件生产逻辑。 |
| `internal/agent/bound_provenance_test.go:547` | 仅测试用例名以 `-` 连接，不生成冒号原因后缀。 |

没有发现第二个 JavaScript `status + ":" + emptyReason` 生产点。发布扫描器 `deploy/demo/replay_site.py`、PUBLIC_CODES、计数码白名单不因本轮而放宽。

## 2. 原始 failed 事件到底记录了什么

以下结论来自本地基线源码；本轮没有读取 DC 原始数据。现场仅已知 `status=failed` 且解码后的 reason 为空，不能声称知道现场那条事件的确切 chunk、agent、时间戳或底层网络错误字符串。

1. **先由 Agent 生成传输结果。** `internal/agent/worker.go:171–173`（正常缓存/stream 路径）以及 226–228（其他上传路径）在上传错误时设置 `ChunkResult.Status = ResultFailed`、`ChunkResult.Error = err.Error()`，然后返回，尚未设置 `ReceiverReason`，也没有 Receiver 签名回执。`internal/protocol/messages.go:101–126` 中 `reason`、`receiver_reason`、`receipt`、`error` 都有相应字段；前三者空时因 `omitempty` 不写入 JSON，`error` 非空则存在于 Agent 发布的 ChunkResult。`cmd/agent/main.go:369–370` 的 Agent stdout 也记录 `error=%s`。
2. **events.jsonl 的 result 行由 Coordinator 写。** `cmd/coordinator/multi.go:970–974` 从 `result.ReceiverReason` 取 `eventReason`；只在 `ApplyVerifiedResult` 返回错误时改为 `applyErr.Error()`。正常接纳的传输失败并不自动把 `result.Error` 复制过来。993 行构造 `metrics.Event`，362–367 行再加 `metrics.receiver_id` 后调用 recorder。
3. **原始 JSONL 常见表现是 reason 字段省略。** `internal/metrics/events.go:16–39` 的 `Reason` 是 `json:"reason,omitempty"`。因此 typed Event 的 `Reason == ""` 在 recorder 输出中通常是没有 `reason` 字段，而不一定是字面上的 `"reason":""`。两者经解码后相同。SessionModel 的公开 SessionEvent 则有显式 `reason` 字段，所以面板 API 中能看到空字符串。
4. **该 Coordinator result 行没有另一个底层错误字段。** Event 类型没有 Error 字段，`applyLaneResult` 没有把 Agent `result.Error` 放进 metrics；本条 metrics 只有注入的 receiver_id。它保留 status、lane、Agent、chunk/attempt、duration 等关联信息，但无法仅凭该行判定是 dial、响应头、总超时或其他上传错误。Agent 的原始 ChunkResult / stdout 可能有具体 Error；本轮没有拿到现场这部分内容，不填补、不推测。
5. `receiver_lane_final reason=receiver_unreachable` 是另一个 lane 终态事件，不能反向编造为每条 failed result 的 reason。本轮仅改变会话投影的键格式，不改上述 Agent/Coordinator/Receiver 生产逻辑和证据分类。

下面是按现有 Event schema 展示的**本地合成形态示意**，不是 DC 原始行；为便于阅读省略了身份、完整性字段与不相关元数据，完整可验证回归 fixture 以本轮测试输出为准：

```json
{"timestamp":"2026-10-21T00:00:01Z","type":"result","session_id":"test-session","chunk_index":1,"attempt":1,"agent_id":"a1","status":"failed","duration_ms":20000,"bytes":1048576,"metrics":{"receiver_id":"r3"}}
```

这里没有 `reason` 和 `error`；不能把 `duration_ms=20000` 这个示意值当成现场观察，也不能仅凭它认定超时类型。回归测试应同时覆盖 omitted reason 和显式空字符串的解码等价性。

## 3. 边界

本审查没有连接服务器、没有 SSH、没有读取真实密钥、没有部署。原有真实运行 fixture 不应被当作本轮新增的空 reason 现场证据；新增回归数据须明确是本地构造，并经过相同的链/MAC 验证与不变的整站发布扫描。浏览器和 static 使用同一 SessionModel 投影，不在前端猜测原因。
