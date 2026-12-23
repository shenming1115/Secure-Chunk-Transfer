# 一对多分发（Multi-Receiver）实现报告

分支：`feature/multi-receiver`（基于 `main` = `91402b2`，stage0 冻结基线）。未修改 `main`、未推送任何标签、未 force push、未改写历史。
设计文档：[`DESIGN.md`](DESIGN.md)。演示原始输出：[`demo-output/`](demo-output/)。

---

## 1. 密钥扫描结果（只报告，未改动任何历史）

**结论：在整个 git 历史中未发现疑似真实的凭据。** 所有命中都是公开的 demo 值、占位符、测试夹具或“检测用的匹配模式字符串”。

**扫描范围与方法**

* 范围：`git rev-list --all` 的全部提交（扫描时为 stage0 的 9 个提交：`8f04999 … 91402b2`，覆盖 `main` 与远端分支；
  完成本工作后对包含新提交在内的 22 个提交复扫了一遍高置信度模式，没有新增命中）。历史中没有删除过文件，也没有二进制文件。
* 方法（逐提交 `git grep`）：
  1. 高置信度格式：PEM 私钥头 `BEGIN … PRIVATE KEY`、AWS `AKIA…`、GitHub `ghp_/gho_/github_pat_`、Slack `xox?-`、
     OpenAI 风格 `sk-…`、Google `AIza…`、NATS nkey 种子 `SU…`/`SUAC…`、JWT `eyJ….eyJ`；
  2. 赋值形态：`password|passwd|pwd|secret|token|api_key|seed` 后接引号字面量；
  3. 高熵字符串：长度 ≥40 的 base64/hex 字面量（逐个人工复核）；
  4. 文件名：`*key*`、`*.pem`、`*secret*`、`.env`、`*cred*` 等。
* 工具：环境中没有 gitleaks/trufflehog，以上为脚本化 `git grep`，属于启发式扫描，不能证明“绝对没有”。

| 文件 | 首次引入提交 | 类型 | 判定 |
|---|---|---|---|
| `config/deployment.example.json:5` `"secret": "dev-secret"` | `2390164` | 共享 HMAC 秘密（示例配置） | **公开 demo 值**（文档 `docs/local-capstone-demo.md` 明确声明“public development key dev-secret”） |
| `compose.yaml:17` `TRANSFER_SECRET=${TRANSFER_SECRET:-dev-secret}` | `91402b2` | 环境变量默认值 | **公开 demo 值** |
| `scripts/run-stage5-live-windows.ps1:30,50` `$Secret = "dev-secret"` | `7fb7573` | 脚本参数默认值 | **公开 demo 值** |
| `internal/receiver/store_test.go:21/24`、`internal/scheduler/scheduler_test.go:12` `"dev-secret"` | `eb2d678` | 测试常量 | **公开 demo 值**（测试夹具） |
| `config/nats-server-secure.example.conf:23,31,39` `CHANGE_*_PASSWORD` | `91402b2` | NATS 账户密码 | **占位符**，非真实值 |
| `README.md:823` `'replace-with-the-transfer-secret'` | `91402b2` | 文档示例 | **占位符** |
| `scripts/run-local-multiprocess-emulation.ps1:42` `'local-emulation-secret-' + $Seed` | `91402b2` | 本地仿真按种子生成的秘密 | **公开 demo 值**（可由公开种子推导，仅用于本地仿真） |
| `config/receiver-keyring.example.json` → `../secrets/hmac-2026-0*.txt` | `91402b2` | 指向密钥文件的路径 | **非凭据**（只有路径；`secrets/` 目录从未提交） |
| `internal/preflight/agents_test.go:115` `Password: "owned-fixture-only"` | `91402b2` | 测试用临时 NATS 密码 | **测试夹具** |
| `internal/receiver/key_leak_test.go` `"manifest-and-audit-secret"`、`internal/transferctl/transferctl_test.go:190` `"wrong-key"`、`…_test.go` 中 `"LEAK"`、`strings.Repeat("a",43)` 令牌等 | `91402b2` | 测试常量 | **测试夹具** |
| `internal/evaluation/bundle.go:559`、`scripts/package-evidence.ps1:15`、`internal/evaluation/evaluation_test.go:138` 中的 `"BEGIN PRIVATE KEY"` 等 | `91402b2` | 泄漏检测器的**匹配模式** | **非凭据**（用于扫描证据包是否泄漏） |
| `config/experiments/*.json` 等处的 64 位十六进制串 | 多个 | SHA-256 摘要（输入文件/配置指纹） | **非凭据** |

本次新增代码中只出现测试用字面量（如 `"lane-secret"`、`"multi-receiver-e2e-secret"`），演示脚本运行时在工作目录内随机生成秘密与密钥文件，均不入库。

---

## 2. 改动的文件清单

`git diff main --stat`：33 个文件（含设计文档、本报告与 7 份演示输出），+3528 / −14 行。没有改动 `internal/scheduler`、`internal/qos`、`internal/evaluation`、任何 formal runner 脚本或已有测试文件。

**修改的已有文件（均为小的增量改动）**

| 文件 | 改动 |
|---|---|
| `internal/protocol/messages.go` | `ChunkTask`/`ChunkResult` 末尾新增可选 `ReceiverID`（`json:"receiver_id,omitempty"`） |
| `internal/crypto/manifest.go` | `ManifestAuthFields` 新增 `RecipientsDigest`；仅非空时追加进 HMAC 输入 |
| `internal/manifest/manifest.go` | `Manifest` 新增 `Recipients`、`KeyEnvelopes`；`AuthFields` 填入 `RecipientsDigest`；`EnvelopeBindingDigest` 排除新字段；`Load` 调用 `validateRecipients` |
| `internal/receiver/store.go` | 用 `manifest.EnvelopeFor(m, receiverID)` 选出本 receiver 的信封（单接收方时返回原信封） |
| `cmd/receiver/main.go` | 3 处 `m.KeyEnvelope != nil` → `manifest.HasKeyEnvelope(m)` |
| `cmd/sender/main.go` | `-receiver-id/-receiver-key-id` 支持逗号列表；≥2 时调用 `AttachKeyEnvelopes`；续传时校验接收方列表 |
| `cmd/coordinator/main.go` | 新增 `-receivers`、`-receiver-unreachable-timeout` 两个参数；≥2 个接收方时进入 `runMultiReceiver`，否则走未改动的 stage0 主循环 |
| `internal/agent/dedup.go` | 去重键加入 `ReceiverID/ReceiverURL`；校验回调结果的 `ReceiverID` |
| `internal/agent/worker.go` | 结果中回填 `ReceiverID` |
| `cmd/agent/main.go` | JetStream 结果消息 ID 在多接收方时追加 `:rcv:<id>` |

**新增文件**

| 文件 | 内容 |
|---|---|
| `cmd/coordinator/multi.go` | 多接收方 lane 调度：共享 Agent 账本、结果路由、独立完成判定/检查点/续传、receiver 健康探测与故障隔离、交错派发 |
| `internal/manifest/recipients.go` | `AttachKeyEnvelopes`、`EnvelopeFor`、`RecipientsDigest`、`validateRecipients` 等 |
| `cmd/sender/recipients.go` | 接收方列表解析、公钥解析、多接收方续传校验 |
| `scripts/multi-receiver-demo.sh` | 本地演示脚本（bash） |
| 测试：`cmd/coordinator/multi_test.go`、`multi_io_test.go`、`multi_integration_test.go`、`cmd/sender/recipients_test.go`、`internal/manifest/recipients_test.go`、`internal/receiver/multi_receiver_test.go`、`internal/agent/multi_receiver_test.go`、`internal/protocol/multi_receiver_test.go`、`internal/crypto/manifest_recipients_test.go`、`internal/crypto/agent_result_receiver_test.go` | 见第 3 节 |
| `docs/multi-receiver/DESIGN.md`、`REPORT.md`、`demo-output/*.txt` | 文档与演示输出 |

---

## 3. 测试结果

### 3.1 build / vet / test

| 检查 | 结果 |
|---|---|
| `go build ./...` | 通过 |
| `go vet ./...` | 通过 |
| `gofmt -l .` | 0 个文件 |
| `go test ./...`（nats-server 在 PATH 上，以便运行端到端测试） | 除 `internal/qos` 的已知间歇性用例外全部通过，见下 |

**`internal/qos` 已知的时序敏感失败（照实记录，未修改也未跳过）**：
`TestNetworkHTTPDelayBandwidthLossStorageAndRecovery`（`network_test.go:428 real healthy payload path never probed`）。

* 第一次完整 `go test ./...`：全部 29 个有测试的包通过（qos 也通过）；
* 第二次完整 `go test ./...`：qos 该用例失败，其余全部通过；
* 为判断是否与本改动有关，做了重复运行对照：

  | 代码 | `go test -count=N ./internal/qos` | 失败次数 |
  |---|---|---|
  | 本分支 | 10 + 30 次 | 1 + 2 = 3/40 |
  | stage0 `91402b2`（独立 worktree） | 10 + 30 次 | 0 + 1 = 1/40 |

  `internal/qos` 只依赖 `internal/storageutil`，与本分支改动的任何包都没有依赖关系（`go list -deps -test ./internal/qos`），被测代码字节相同；
  两边都出现同一失败，判定为既有的时序敏感问题，样本量下差异不显著。

**最终一次完整检查（全部代码与文档定稿后）**：`go build ./...` 通过、`go vet ./...` 通过、`gofmt` 0 个文件、
`go test -count=1 ./...` 29 个有测试的包**全部通过**（含 `internal/qos`），退出码 0。

### 3.2 新增测试覆盖

| 包 / 文件 | 测试要点 |
|---|---|
| `internal/protocol` | 单接收方 JSON 不含 `receiver_id`；多接收方往返 |
| `internal/crypto` | 空 `RecipientsDigest` 时 manifest 签名与 stage0 完全一致；非空时被认证；Agent 结果签名覆盖 `receiver_id`（篡改/删除都会失效） |
| `internal/manifest` | 3 个接收方各自解封得到同一数据密钥；不能解开他人信封；非接收方被拒；删除/替换接收方或信封使签名失效；Load 拒绝顺序/数量/重复/混用/绑定不一致；单接收方 manifest 的 JSON 与签名不变 |
| `internal/receiver` | 列出的每个接收方都能用自己的信封打开会话、ledger 不含数据密钥；未列出的接收方被拒；冒用他人身份失败 |
| `cmd/sender` | 接收方列表解析、公钥解析、多接收方续传校验（列表变化/重排/错误秘密/过期都拒绝） |
| `internal/agent` | 两个 lane 同一 (chunk, attempt) 都会真实执行；同一 lane 的重复投递仍去重；回调结果 lane 不符被拒；Worker 回填 `receiver_id` 并上传到 lane 的 URL |
| `cmd/coordinator`（单元） | `-receivers` 解析；与 manifest 接收方列表核对；**各 lane 共享同一 Agent 账本**；**某 lane 的拒收收据对共享 S/O 的影响与单接收方 State 处理同一收据完全相同**（证明未新增信任逻辑）；结果路由；lane 失败只影响自己且释放租约、不改信任；交错派发；任务构造（stage0 分配签名字段）；健康探测暂停/恢复；结果/心跳解码（会话、签名、能力、重放、时效）；逐 lane 最终校验（伪造状态签名失败）；逐 lane 续传（含不可达 lane 单独失败、共享账本恢复）；密钥吊销/过期在所有 lane 释放租约 |
| `cmd/coordinator`（端到端） | `TestRunMultiReceiverEndToEndIsolatesUnreachableReceiver`：真实 nats-server + 真实 sender/receiver store + 进程内 Agent，3 个接收方中 r3 不可达 → r1/r2 文件逐字节一致、各自有检查点，r3 单独失败、从未被派发任务，退出码 1。nats-server 不在 PATH 时自动 skip |

新代码语句覆盖率（`go test -coverprofile`，nats-server 可用时）：

| 文件 | 覆盖率 |
|---|---|
| `cmd/coordinator/multi.go` | 84.9%（483 条语句） |
| `internal/manifest/recipients.go` | 87.1% |
| `cmd/sender/recipients.go` | 94.6% |

### 3.3 向后兼容验证（单接收方）

用 stage0 二进制（从 `91402b2` 独立 worktree 构建）与本分支二进制，在相同条件下各跑一次单接收方传输，并用一个 NATS 订阅器记录全部任务/结果消息：

| 配置 | 结果 | 任务/结果/收据/分块 JSON 字段集合 | 是否出现 `receiver_id` | 检查点文件 |
|---|---|---|---|---|
| stage0 二进制，`-receiver URL` | FINAL_VERIFY_OK，SHA-256 一致 | 基准 | 否 | `cp.json` |
| 本分支，`-receiver URL` | FINAL_VERIFY_OK，SHA-256 一致 | **与 stage0 完全相同** | 否 | `cp.json` |
| 本分支，`-receivers r1=URL`（单项） | FINAL_VERIFY_OK，SHA-256 一致 | **与 stage0 完全相同** | 否 | `cp.json` |

另外：两边生成的单接收方 manifest 顶层字段集合相同；stage0 receiver 能加载本分支 sender 生成的单接收方 manifest，本分支 receiver 也能加载 stage0 manifest（签名与信封均通过）。

---

## 4. 演示结果

脚本：`scripts/multi-receiver-demo.sh`（1 个 sender、N 个 receiver、M 个 agent、NATS JetStream，全部 127.0.0.1；随机文件；逐个 receiver 核对 SHA-256）。
依赖：`go`、`jq`、`sha256sum`、`nats-server`（PATH 或 `NATS_SERVER=`）。秘密与私钥只以文件路径传递。

| 输出文件 | 场景 | 参数 | 结果 |
|---|---|---|---|
| [`01-basic-3recv-3agents.txt`](demo-output/01-basic-3recv-3agents.txt) | 基本：3 receiver × 3 agent，8 MiB，加密 + 每接收方密钥信封 | 默认 | **PASS**，3/3 SHA-256 一致 |
| [`02-4recv-4agents.txt`](demo-output/02-4recv-4agents.txt) | 4 receiver × 4 agent，32 MiB | `-r 4 -a 4 -s 32 -c 1024` | **PASS**，4/4 |
| [`03-failure-isolation.txt`](demo-output/03-failure-isolation.txt) | r3 在已接收 3 个分块后被 kill | `-k -s 64 -c 2048` | **PASS**：r1/r2 verified，r3 `receiver_unreachable` 单独失败；所有 Agent S=1.000 |
| [`04-coordinator-resume.txt`](demo-output/04-coordinator-resume.txt) | coordinator 传输中被 SIGKILL，`-resume` 重启 | `-R -s 48 -c 1024` | **PASS**：各 lane 从各自检查点 + 各自 receiver ledger 续传（r1=12、r2=2、r3=1 块），3/3 |
| [`05-malicious-agent.txt`](demo-output/05-malicious-agent.txt) | a3 篡改每个分块 | `-m -s 16 -c 512` | **PASS**：a3 被 3 个接收方各拒收 1 次，共享账本中 S=0.233 并被隔离（与 stage0 单接收方演示记录的 0.233 一致），3/3 |
| [`06-erasure-coded.txt`](demo-output/06-erasure-coded.txt) | v4 RS 4+2 纠删码 | `-e` | **PASS**，3/3 |
| [`07-strict-identity.txt`](demo-output/07-strict-identity.txt) | Agent Ed25519 签名 + coordinator 签发的 scoped capability | `-S` | **PASS**，3/3 |

基本场景输出摘录（完整内容见文件）：

```
[demo 12:4x:xx] manifest recipients: ["r1","r2","r3"]  envelopes: 3  chunks: 32
  MULTI_RECEIVER session=… receivers=r1,r2,r3 mode=dual-trust-adaptive policy=dual-trust-adaptive
  LANE_FINAL_VERIFY_OK receiver=r1 …
  LANE_FINAL_VERIFY_OK receiver=r2 …
  LANE_FINAL_VERIFY_OK receiver=r3 …
  MULTI_RECEIVER_FINAL_OK session=… verified=3/3

RECV   STATUS     SHA256                                                             MATCH
r1     verified   <与源文件相同>                                                      YES
r2     verified   <与源文件相同>                                                      YES
r3     verified   <与源文件相同>                                                      YES
receivers with matching SHA-256: 3/3
RESULT: PASS
```

复现：`NATS_SERVER=/path/to/nats-server scripts/multi-receiver-demo.sh [-r N] [-a N] [-s MiB] [-c KiB] [-k|-R|-m|-e|-S]`。

---

## 5. 硬约束遵守情况

| 约束 | 情况 |
|---|---|
| 不修改 Dual-Trust 信任计算、评分公式、隔离规则、权重 0.45/0.40/0.15 与阈值 | `internal/scheduler` 零改动（`git diff main -- internal/scheduler` 为空）。多接收方只是对每个 lane 调用原有函数，并共享 `State.Agents` |
| 不修改 formal runner、`internal/qos` | 零改动 |
| 每个 receiver 的收据按现有方式进入信任更新，不新增信任逻辑 | 每个结果仍由未改动的 `ApplyVerifiedResult` 处理；单元测试证明 lane 收据对 S/O 的影响与单接收方逐值相同 |
| 密钥只经文件路径或环境变量传递 | 新增参数（`-receivers`、逗号分隔的 receiver/key ID）都是公开标识；演示脚本的秘密与私钥全部是文件路径 |
| 不合并 main、不改 main、不推标签、不 force push | 遵守；只推送了 `feature/multi-receiver` |
| 不为让测试通过而修改已有测试断言 | 没有修改任何已有测试文件 |

---

## 6. 需要决策

1. **provenance-v1/v2 策略的多接收方支持**（DESIGN D7）。provenance-v2 的证据目的地是 scheduler 配置中的单一值
   `Config.EvidenceDestination`，任务、Agent 内容声明与 receiver 收据都绑定它。支持多目的地需要修改 `internal/scheduler`
   的证据/归因路径，属于信任证据逻辑，因此本原型在多接收方模式下对这两个策略**启动即报错**，未实现。需要决定是否允许修改
   scheduler 的证据路径（例如按 lane 设置目的地并在收据校验时按 lane 比对）。
2. **说谎的 receiver**（DESIGN 第 5 节）。在共享信任账本下，一个恶意 receiver 的拒收收据会拉低诚实 Agent 的全局 S
   （单元测试 `TestRejectingReceiptFromOneLaneLowersSharedSecurityTrust` 明确展示了这一暴露面）。任何缓解（交叉验证、
   按 (agent, receiver) 分域、receiver 信誉）都需要新增信任逻辑，按要求未实现。
3. **不可达 receiver 导致的 O 下降**（局限 L4）。传输失败的结果仍按原逻辑扣减诚实 Agent 的 O。本原型用“失败后立即探测并暂停 lane”
   把影响从演示中的 20 次失败降到约 2 次（DESIGN D19），但没有从信任更新中排除这些失败——那样做就是修改信任逻辑。是否要把
   “receiver 已被判定不可达期间的传输失败”排除出 O，需要决策。
4. **stage0 已有的 receiver ledger 上限问题（与本改动无关，但会影响演示/实验规模）**。后续已在独立分支
   `fix/ledger-bound`（基于 `91402b2`）上做了完整调查与最小修复，详见该分支的 `docs/stage0-ledger-bound.md`；
   本分支未合入该修复。原始描述：merkle-root 模式下 receiver ledger 为每个已完成分块保存
   Merkle 证明，而 ledger 上限按 `2 × manifest 大小 + 余量` 估算（`internal/receiver/resources.go` `estimateLedgerBytes`），
   manifest 本身不含这些证明。分块较多时 ledger 超限，后续分块全部返回 `write_failed`，最终校验失败。
   * 复现：32 MiB / 256 KiB = 128 块，单接收方，**用 stage0 二进制**：`completed=82 failed=46 … FINAL_VERIFY_FAILED`；
     本分支单/多接收方结果相同；与 receiver 并发写上限无关（`-max-concurrent-writes 16` 仍失败）。
   * 48 块及以下的所有演示都正常。演示脚本因此使用较大的分块。
   * 修复会改变基线 receiver 的资源记账行为（影响正式实验可比性），因此未修改，需决定是否在基线中修复。
5. **分支名**。会话环境指定的开发分支是 `claude/multi-receiver-capstone-ci0h0t`，任务书要求 `feature/multi-receiver`；按任务书推送到了
   `feature/multi-receiver`，环境指定分支保持原样（与 `main` 相同）。另外本地克隆中没有 `stage0-frozen` 标签，基线以提交 `91402b2` 为准。

---

## 7. 已知局限

* **L1 receiver 被假设可信**（见“需要决策”2）。
* **L2 provenance-v1/v2 未支持多接收方**（见“需要决策”1）。
* **L3 Sender 出口带宽**：方案 (b) 每个 (分块, 接收方) 任务都要从 Sender 取数据。已加入 Agent 侧分块缓存（第 9 节），
  但只有当同一 Agent 恰好承担同一分块的多个 lane 时才命中，实测 Sender 拉取减少 27–49%，离理想的 1 倍还有距离。
* **L4 不可达 receiver 仍会造成少量 O 扣减**（见“需要决策”3）。
* **L5 legacy HMAC 收据不绑定接收方身份**：所有 receiver 共享 HMAC 秘密，恶意 Agent 理论上可以把 r2 的收据冒充为 r1 的结果。
  该 lane 的最终签名状态校验会失败（能检测、不能预防）。scoped capability 同样不绑定接收方（capability 的 `AssignmentID`
  保持 stage0 格式，receiver/sender 无需改动）。provenance-v2 的 `destination_id` 若存在，coordinator 会做一致性检查并丢弃不符的结果。
* **L6 外围工具未适配**：`transfer-batch`、`transferctl` 控制台/监视器、evaluation 管道仍只理解单接收方；多接收方事件以
  `metrics.receiver_id` 字段区分 lane，现有分析工具会把它们混在一起统计。
* **L7 续传时共享账本取第一个可加载的 lane 检查点**：各 lane 检查点保存的是同一账本在不同时刻的快照，偏差有界（最后若干个事件）。
* **L8 心跳/结果校验代码在 `multi.go` 中复制了 stage0 闭包的逻辑**（为保证单接收方路径零改动），两处需要同步维护。

## 8. 未完成事项

* provenance-v1/v2 多接收方支持（需决策，见上）。
* 说谎 receiver 的检测与缓解（需决策，见上）。
* 让同一分块的多个 lane 倾向分给同一个 Agent（提高缓存命中率）：这需要改变调度器的选择，属于需要决策的范围，未做。
* `transfer-batch` / `transferctl` / evaluation 管道的多接收方适配。
* 多主机（非 127.0.0.1）与 netem 网络条件下的验证；未做性能/统计对比实验。
* 没有为多接收方新增 Windows PowerShell 版本的演示脚本（仓库其余脚本多为 PowerShell）。

---

## 9. 追加工作：Agent 侧分块缓存

**目的**：在方案 (b) 下减少 Sender 出口流量，不改变信任逻辑和调度选择。

**实现**（`internal/agent/chunk_cache.go`，`internal/agent/worker.go`，`cmd/agent/main.go`）

* 进程内 LRU，按字节数（`-chunk-cache-bytes`，默认 64 MiB，0 表示关闭）和存活时间（`-chunk-cache-ttl`，默认 1 分钟）设上限；
  同一 key 的并发请求只向 Sender 取一次。
* 键是 `(Sender URL, session, manifest digest, chunk index, offset, size, nonce, AEAD nonce)`，所以不同会话、不同 manifest
  或不同的认证分块之间不会混用。缓存内容包括 payload 和 Sender 返回的分块元数据（含 Merkle 证明）；HMAC 和 capability
  仍使用各个任务自己的值。
* **只对带 `receiver_id` 的任务（多接收方 lane）、并且只在普通路径（没有故障注入、没有 provenance）使用。**
  单接收方任务继续走 stage0 的流式上传；单元测试 `TestWorkerCacheFetchesOnceForSeveralReceiverLanes` 断言了这一点。
* 缓存不承担任何完整性判断：每个 receiver 照常逐块校验。

**测量**（`demo-output/08-cache-on.txt` 与 `09-cache-off.txt`：3 个 receiver、3 个 agent、16 MiB / 256 KiB = 64 块）

| 配置 | lane 派发数 | Sender 实际拉取次数 |
|---|---|---|
| 缓存关闭（`-C`） | 193 | 193 |
| 缓存开启 | 193 | 118（命中 74 次） |

其他演示中拉取减少 27–49%（见各输出文件末尾的 `agent chunk cache` 行）。理想情况是每个分块只拉一次，这里是 64 次。

**局限**

* 只有同一 Agent 恰好承担同一分块的多个 lane 时才会命中。Dual-Trust 调度器按 S/O/性能独立地为每个 lane 选 Agent；
  如果把同一分块的多个 lane 固定给同一个 Agent，就等于改了调度选择，所以没做，列为需要决策的未来工作。
* 第二个 lane 命中缓存时不会再访问 Sender，Sender 也就不会校验该 lane 任务的 fetch capability。Agent 手里本来就有
  该 lane 的有效 capability，数据也已在本地，所以没有扩大 Agent 能拿到的数据范围；但 Sender 侧的 fetch 审计记录会少于派发数。
* 缓存在内存中；分块很大时，64 MiB 的默认预算只能容纳很少的分块。

**加入缓存后的检查**：`go build ./...`、`go vet ./...` 通过，`gofmt` 0 个文件；`go test -count=1 ./...` 29 个有测试的包全部通过（含 `internal/qos`），退出码 0；新增缓存测试在 `-race` 下通过；9 个演示场景全部 PASS。
