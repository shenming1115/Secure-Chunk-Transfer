# 2 agent 卡死：“任务投递丢失”的定位（只读分析，未改 Go 代码）

**结论：根因是 agent 的订阅时序。** agent 先发出第一条心跳，然后才创建自己的定向 JetStream 消费者，而这个消费者用的是 `DeliverPolicy=new`。coordinator 一收到心跳就开始分配任务。如果第一条定向任务在消费者创建之前（或创建的同一时刻）已经存入 stream，`DeliverNew` 的起始序号会落在它之后，这条任务就永远不会投递给该 agent。NATS 的行为完全符合 `DeliverNew` 的语义，不是投递故障。测试工具的启动顺序与 stage5 启动脚本相同（先起 agent，再起 coordinator），它只是让这个竞态窗口与 coordinator 的第一次分配重合，本身没有错误。只有 2 个 agent 时，这次丢失再加上恶意 agent 被隔离，就会触发 strict targeting 下的永久等待（见下文“卡死的链条”）。

## 证据

### 1. 代码中的顺序（`91402b2`，`cmd/agent/main.go`）

| 行 | 动作 |
|---|---|
| 161 | `waitForTransferStream`：每 250 ms 轮询，直到 coordinator 创建 stream `SECURE_TRANSFER` |
| 200 | `publishHeartbeat`：**第一条心跳**，coordinator 收到后把 agent 登记为可分配 |
| 201 | `go heartbeatLoop` |
| 363 | `js.Subscribe(transfer.task.<id>, Durable "agent-target-v2-<id>", DeliverNew, …)`：**定向消费者在这里才创建** |
| 375 | 共享队列消费者 `replica-agents-v2`，同样是 `DeliverNew` |
| 387 | 日志 `listening on targeted=…` |

agent 要等 coordinator 创建 stream 后才发出第一条心跳，所以所有 agent 的首条心跳都恰好落在 coordinator 开始调度的时刻。stage5 启动脚本的顺序也一样：agent 在 `scripts/run-stage5-live-windows.ps1:1267` 启动，等 1 s 后在 `:1294` 启动 coordinator。

### 2. 带 NATS 协议跟踪的复现（`tools/diagnose_lost_delivery.sh`）

`nats-server -V -T` 记录每条入站发布（含载荷）、每个 JetStream API 请求，以及服务器下发的每条消息。`tools/lost_delivery_report.py` 对每个 agent 给出以下信息：

* 定向消费者 `agent-target-v2-<id>` 的 CREATE 请求时刻与服务器应答时刻；
* 每条发到 `transfer.task.<id>` 的任务：载荷到达时刻、JetStream PubAck 时刻（coordinator 的 `js.PublishMsg` 是同步等待 PubAck 的，`internal/natsutil/jetstream.go:45`）、任务身份（`Nats-Msg-Id: task:<file>:<session>:<chunk>:<attempt>`）；
* **NATS 是否投递过**：JetStream 每次推送都带回复主题 `$JS.ACK.<stream>.<consumer>.<delivered>.<stream_seq>.<consumer_seq>…`，由此得到每个消费者实际收到过的全部 stream 序号；
* agent 日志里有没有 `processing chunk=N attempt=M`。

stream 序号按服务器收到 stream 主题发布的顺序编号。脚本会核对映射：某个消费者收到的序号必须都对应发给该 agent 的任务。24 次运行中只有 1 次出现 1 处偏差（2agents/r5，agent 结果消息并发交错，导致序号差一）。所有丢失都发生在 **seq 1**，即 stream 中的第一条消息，不存在歧义。

参数：4 MiB、256 KiB 分块、2 s 租约、coordinator 75 s 超时、persistent-malicious、dual-trust-adaptive、JetStream。

| 运行 | coordinator 退出码 | 完成时间 (s) | 丢失的任务（agent，分块） | 该分块的重试 |
|---|---|---|---|---|
| 2agents/r1 | 0 | 2.28 | evil-agent chunk2 | att2 → normal-agent，2.3 s |
| 2agents/r2 | **124（卡死）** | — | **normal-agent** chunk1 | att2 → evil-agent，30.7 s |
| 2agents/r3 | 0 | 0.42 | — | |
| 2agents/r4 | 0 | 1.20 | — | |
| 2agents/r5 | 0 | 1.18 | — | |
| 2agents/r6 | 0 | 2.28 | evil-agent chunk0 | att2 → normal-agent，2.3 s |
| 2agents/r7 | 0 | 2.28 | evil-agent chunk1 | att2 → normal-agent，2.3 s |
| 2agents/r8 | 0 | 2.28 | evil-agent chunk7 | att2 → normal-agent，2.3 s |
| 2agents/r9 | 0 | 1.19 | — | |
| 2agents/r10 | 0 | 2.28 | evil-agent chunk2 | att2 → normal-agent，2.3 s |
| 2agents/r11 | **124（卡死）** | — | **normal-agent** chunk2 | att2 → evil-agent，30.7 s |
| 2agents/r12 | 0 | 1.21 | — | |
| 4agents/r1 | 0 | 5.73 | third-honest-agent chunk8 | att2 → evil-agent，5.2 s |
| 4agents/r2 | 0 | 0.16 | — | |
| 4agents/r3 | 0 | 2.28 | normal-agent chunk2 | att2 → second-honest-agent，2.2 s |
| 4agents/r4 | 0 | 0.42 | — | |
| 4agents/r5 | 0 | 0.44 | — | |
| 4agents/r6 | 0 | 2.28 | normal-agent chunk0 | att2 → second-honest-agent，2.3 s |
| 4agents/r7 | 0 | 2.28 | normal-agent chunk6 | att2 → third-honest-agent，2.3 s |
| 4agents/r8 | 0 | 2.27 | evil-agent chunk2 | att2 → third-honest-agent，2.3 s |
| 4agents/r9 | 0 | 0.43 | — | |
| 4agents/r10 | 0 | 2.27 | evil-agent chunk0 | att2 → third-honest-agent，2.3 s |
| 4agents/r11 | 0 | 2.28 | second-honest-agent chunk4 | att2 → third-honest-agent，2.3 s |
| 4agents/r12 | 0 | 2.28 | normal-agent chunk10 | att2 → second-honest-agent，2.3 s |

在全部 24 次运行中：

* 15 次有一条从未处理的定向任务（2 agent 7/12，4 agent 8/12）。**每一条都是 stream 的 seq 1**，也就是 coordinator 本次运行发出的第一条任务；也都是该 agent 收到的第一条定向任务。
* 这 15 条全部 **NATS 从未投递**：对应消费者的推送里没有这个序号，它收到的第一条是 seq 2 或更后。所以不是“agent 收到后丢掉了”。
* 时序：11 条是 PubAck 早于消费者 CREATE 请求（STORED BEFORE），4 条是 PubAck 落在 CREATE 请求与应答之间（stored during）。另有 1 条 stored during 的任务被投递了，说明 CREATE 处理期间结果取决于竞态。跟踪里所有在 CREATE 应答之后才存入的任务都被投递并处理了。唯一一处显示为 “stored after … NOT DELIVERED” 的，是上面说的 2agents/r5 编号偏差，那条任务实际已被处理。
* 例：2agents/r2 中，normal-agent 的 chunk1 载荷在 `00:04:59.548291` 到达服务器，CREATE 请求载荷在 `.548302`（晚 11 µs），PubAck 在 `.548456`，CREATE 应答在 `.549128`。该消费者收到的序号从 2 开始，chunk1 一直没有被投递。

每次运行的完整输出见 `reports/`，原始跟踪、coordinator / agent 日志和 events.jsonl 见 `runs.tar.gz`。

### 3. 原有冒烟数据（没有跟踪，只用日志）

`tools/lost_task_logcheck.py` 对比 coordinator 的 `ASSIGN` 与 agent 的 `processing` 行。上一轮的 16 次冒烟运行（`../../smoke/stage0-smoke-runs-v1-stage5-format.tar.gz`）中，**13/16 次运行的第一条 ASSIGN 从未被目标 agent 处理**，涉及所有模式和场景。两次 FAIL（persistent-malicious dual-trust r1、r2）丢失的都是 normal-agent 的第一条任务。

## 卡死的链条（2agents/r2，`coordinator.log` 与 events.jsonl）

1. `00:04:59.548` normal-agent 的第一条任务 chunk1 被分配，因竞态没有投递（上节）。
2. `00:04:59.592` evil-agent 交回篡改数据（hash_mismatch），被隔离。
3. `00:05:01.548` chunk1 租约超时，`timeout … requeued`，normal-agent 被加入该分块的 avoid 列表。
4. 从此 chunk1 只剩两个选择：被隔离的 evil-agent（不可选），或者 avoid 列表中的 normal-agent，后者在调度器里属于 fallback 池（`internal/scheduler/trust.go:430-433`），会被选出并返回 `fallback_no_healthy_agent`（`scheduler.go:566`）。coordinator 在 strict targeting 下拒绝 fallback 目标（`cmd/coordinator/main.go:865`），只写 `WAIT chunk=1 reason=fallback_no_healthy_agent`，不发布任务。
5. 约 30 s 后 evil-agent 隔离到期，被分到 chunk1 的 attempt 2；它再次篡改，又被隔离，于是回到第 4 步。其余分块都已完成，所以 coordinator 一直等到 75 s 超时（退出码 124）。

## 3 个诚实 agent + 1 个恶意 agent

12 次中 **0 次卡死**，全部完成（coordinator 退出码 0）。同样的丢失仍然发生（8/12），但丢失分块超时后会改派给另一个健康的诚实 agent，所以不会卡死。代价是完成时间多出一个租约：有丢失的运行约 2.28 s，没有丢失的约 0.16–0.44 s。

## 就绪门槛：“listening on targeted=” 日志行

### 位置（`91402b2`，`cmd/agent/main.go`）

| 行 | 动作 |
|---|---|
| 363 | `js.Subscribe(…, nats.Durable("agent-target-v2-<id>"), nats.DeliverNew(), …)`：定向消费者 |
| 375 | `js.QueueSubscribe(…, nats.Durable("replica-agents-v2"), nats.DeliverNew(), …)`：共享队列消费者 |
| 382-384 | `nc.Flush()` |
| **387** | `log.Printf("agent %s listening on targeted=%s shared=%s queue=%s", …)` |

日志行在两次消费者创建**之后**。创建是同步的：nats.go v1.52.0 的 `js.Subscribe` → `upsertConsumer`（`js.go:1952`）→ `apiRequestWithContext`（`jsm.go:536`）→ `nc.RequestWithContext`（`js.go:3550`），也就是向 `$JS.API.CONSUMER.CREATE.SECURE_TRANSFER.agent-target-v2-<id>.…` 发请求，并等服务器应答后才返回。服务器在应答之前已经确定了 `DeliverNew` 的起始序号，所以日志行出现时，之后存入 stream 的定向任务都会投递给该 agent。跟踪数据也印证了这一点：所有在 CREATE 应答之后存入的任务都被投递了。因此，**把每个 agent 的这行日志作为启动 coordinator 的门槛，就能消除这个竞态。**

**前提：stream 必须先存在。** agent 在第 161 行 `waitForTransferStream` 处一直等到 stream `SECURE_TRANSFER` 出现，才会走到第 200 行（第一次心跳）和第 363 行（订阅）；而 stream 通常由 coordinator 创建（`cmd/coordinator/main.go:223`）。如果 stream 不存在、coordinator 又还没启动，agent 永远打印不出这行日志，门槛会变成死锁。所以门槛方式需要编排先创建 stream：`tools/precreate_stream.py` 用 NATS 文本协议发 `$JS.API.STREAM.CREATE.SECURE_TRANSFER`，配置与 `internal/natsutil/jetstream.go:24-32` 的 `AddStream` 相同。coordinator 启动后，`EnsureTransferStream` 发现 stream 已存在，会以同样的 subjects 和去重窗口 `UpdateStream`，跟踪中可以看到一次 CREATE、一次 UPDATE。

另外注意：Windows 多进程仿真脚本 `scripts/run-local-multiprocess-emulation.ps1:228-257` 并**不是**“等日志行再启动 coordinator”。（上一版报告误称它为“DC 冒烟脚本”，已更正：DC 上实际运行的是另一个 bash 脚本，先启动 agent、等 listening 日志、最后启动 coordinator，使用 Core NATS，见下文“Core NATS”一节。）它先启动 coordinator（注释写明由 coordinator 创建 stream，以免 agent 和 stream 互相等待），0.5 s 后启动 agent，然后只等 agent-1 的日志行；此时 coordinator 早已在调度，这个等待对竞态没有作用。

### 三种启动方式对比（JetStream，3 诚实 + 1 恶意，各 12 次，同一跟踪工具）

`tools/diagnose_lost_delivery.sh OUT 4 {gate|winemu|sleep1}`。完成时间按 2026-10-08 的定义计算，即从首个 assignment 事件到 final verified，不含启动与就绪等待；最后一列是 coordinator 启动到首个 assignment 的时间，单独列出：

| 启动方式 | 做法 | 首任务丢失 | 卡死 | 完成时间中位数（无丢失 / 有丢失） | coordinator 启动 → 首个分配（中位数） |
|---|---|---|---|---|---|
| `gate` | 预先创建 stream → 启动 agent → 等**每个** agent 的 `listening on targeted=` → 启动 coordinator | **0/12** | 0/12 | 0.18 s / — | 0.93 s |
| `winemu` | 与 Windows 仿真脚本相同：coordinator → 0.5 s → agent → 等 agent-1 的日志行（不影响 coordinator） | 9/12 | 0/12 | 0.18 s / 2.03 s | 0.50 s |
| `sleep1` | 与 stage5 启动脚本相同：agent → 固定 sleep 1 s → coordinator | 12/12（本批）；连同上一批 4 agent 共 20/24 | 0/12 | — / 2.03 s | 0.25 s |

* `gate` 的 12 次运行中，第一条任务都在最后一个消费者 CREATE 应答之后 992–997 ms 才存入。原因是 agent 的第一次心跳发生在 coordinator 订阅心跳之前，coordinator 要等下一次心跳（间隔 1 s）才开始分配。所以门槛方式没有丢失，代价是启动多等约 1 s；按新的完成时间定义（从首个分配算起），这段等待不计入完成时间，无丢失的运行在各种启动方式下都是 0.18 s，一次首任务丢失让完成时间多出约 1.85 s。
* `winemu` 与 `sleep1` 丢失的仍然都是 stream seq 1，都是 NATS 从未投递。
* 原始跟踪和日志在 `start-modes.tar.gz`，每次运行的报告在 `reports/start-*.txt`。

### Core NATS（DC 上实际使用的传输）

DC 上实际运行的 bash 脚本使用 Core NATS：先启动 agent，等 listening 日志，最后启动 coordinator。你报告的两次运行都没有丢失。用同一跟踪工具复现（`TRANSPORT=core tools/diagnose_lost_delivery.sh OUT 4 {gate|sleep1}`，3 诚实 + 1 恶意，各 12 次）：

| 启动方式 | 首任务丢失 | 卡死 | 定向任务：发布 / 服务器投递 / 在 agent SUB 之前发布 | agent SUB → 它的第一条定向任务（最小 / 中位数） |
|---|---|---|---|---|
| `gate`（与 DC bash 脚本相同） | **0/12** | 0/12 | 合计 456 / 456 / 0（两种方式合计） | 1.001 s / 1.013 s |
| `sleep1` | 0/12 | 0/12 | 同上 | 2.001 s / 2.010 s |

* 跟踪中可以看到每个 agent 的 `SUB transfer.task.<id>` 和服务器的每次 `MSG transfer.task.<id>` 下发。Core NATS 不缓存消息，订阅之前发布的任务会直接被丢弃，所以同样的竞态在原理上也存在。
* 但在 Core NATS 下 agent 不等 stream（`cmd/agent/main.go:156-163` 只在 `-jetstream` 时等待），启动后立刻发心跳并订阅。所以即使用固定 sleep，订阅也比第一条任务早约 2 s；在 JetStream 下，agent 要等 coordinator 创建 stream，它的第一次心跳和订阅因此恰好落在 coordinator 开始调度的时刻，这才让竞态几乎每次都发生。
* 因此 Core NATS 下固定 sleep 的安全余量完全取决于 agent 的启动速度（机器负载、密钥加载等）；门槛方式从顺序上保证了订阅先于发布。这支持“禁止固定 sleep”的决定。
* 原始跟踪在 `core-nats.tar.gz`，报告在 `reports/core-*.txt`。

### 检测器的验证

流水线的数据质量检测（`trustan/quality.py`，见主 README）在全部 60 次带跟踪的运行上（本节 36 次，加上前文 24 次）与跟踪得出的事实**完全一致**：用 agent 日志判断 60/60，只用 events.jsonl 判断也是 60/60。

## 对正式分析的影响（需要你知道的）

* **完成时间（H2b）**：每发生一次首条任务丢失，完成时间就多出约一个租约（2 s）。这是启动竞态造成的，与信任机制无关，所有模式都会受影响，但会增加方差。如果某个模式启动更快或更慢，也可能带来偏差。
* **H3b（最低 O、deprioritized 轮次）与 H3a**：如果丢失的恰好是故障诚实 agent 的第一条任务，它会在故障窗口**之前**多吃一次租约超时（运行证据），从而降低 O，并可能让它进入 deprioritized。上一轮冒烟中 `temporary-timeout-recovery-dual-trust-adaptive-full-r1` 就是这种情况：temporary-agent 的第一条任务 chunk19 丢失。
* 按 2026-10-08 的决定，流水线把首任务丢失作为数据质量列输出（`runs.csv`、`results.md`）。发生丢失的运行照常计入（PASS/FAIL 不变），H2b、H3b-minO 和 H3b-deprioritized 额外输出排除这些运行的敏感性分析。
* 完成时间受到的影响取决于传输长度：16 个分块的运行约多 1.9 s，64 个分块的运行为 0（丢失的分块重试时，其他分块还在传输）。正式实验是 64 MiB / 256 KiB = 256 个分块，预计影响主要不在完成时间上，而在 H3 指标上（故障诚实 agent 在故障前多一次超时）。
* 不改 Go 代码的缓解办法是上文的 `gate` 启动方式（编排预先创建 stream，等每个 agent 的就绪日志行）。按 2026-10-08 的决定，正式数据采用这种启动方式，禁止固定 sleep；启动多出的约 1 s 不计入完成时间（完成时间从首个 assignment 算起）。根本修复是让 agent 在第一次心跳之前完成订阅，属于 Go 代码修改，本次没有做。
