# 一对多分发（Multi-Receiver）设计文档

状态：原型（prototype），分支 `feature/multi-receiver`，基线 `stage0-frozen` = `91402b2`。
范围：一个 Sender 持有的一份文件，在一次会话（session）内同时可靠地分发给 R ≥ 2 个 Receiver。

本文先给出总体方案，再逐条回答任务书要求的 6 个问题，最后是决策记录与局限。

---

## 0. 总体方案一览

```
                 manifest (一份，所有角色共享同一个文件)
                 ├─ session_id / manifest_id / chunks[...]       ← 与 stage0 完全相同
                 ├─ recipients: [r1, r2, r3]                     ← 新增（仅 R≥2）
                 └─ key_envelopes: [E(r1), E(r2), E(r3)]         ← 新增（仅 R≥2）

Sender ──(按需提供分块)──▶ Agent ──(推送)──▶ Receiver r_k
                               ▲
Coordinator：每个 receiver 一条 “lane”（车道），每条 lane = 一个独立的 scheduler.State
             （独立的分块状态/重试计数/检查点/最终校验），
             所有 lane 共享同一个 Agent 统计表（同一份 S/O/性能），
             任务 = (分块 i, 接收方 r_k)，结果按 result.receiver_id 路由回 lane。
```

关键原则：

* **不改信任计算**：每条 lane 仍调用原有的 `State.ApplyVerifiedResult` / `DueTasks` / `SelectAgentForChunk`；
  多接收方只是“多次调用现有函数”，并让各 lane 的 `State.Agents` 指向同一个 map，使每个 receiver 的收据
  按 stage0 的方式进入同一个 Agent 的 S/O 更新。`internal/scheduler`、`internal/qos`、权重与阈值均未修改。
* **单接收方零差异**：所有新字段都是 `omitempty`，且只有在 R ≥ 2 时才会被赋值；单接收方时代码走的是
  stage0 原有路径（coordinator 的多 lane 逻辑在独立文件 `cmd/coordinator/multi.go` 中，仅当配置 ≥2 个接收方时进入）。

---

## 1. 密钥封装

* Sender 生成**一个**会话数据密钥 `DK`（与 stage0 相同，XChaCha20-Poly1305 加密所有分块，分块密文、nonce、
  manifest 与接收方数量无关）。
* 对每个接收方 `r_k`：用其 X25519 公钥执行与 stage0 完全相同的 `keyenvelope.WrapKey`，得到信封 `E(r_k)`。
  每个信封的 `Binding` 中 `ReceiverID / ReceiverKeyID` 是该接收方自己的，`ManifestBindingDigest` 对所有接收方相同。
* manifest 新增两个字段（仅 R ≥ 2 时出现）：
  * `recipients`：全部接收方 ID 的有序列表；
  * `key_envelopes`：与 `recipients` 一一对应的信封列表。
  
  单接收方时仍使用原来的 `key_envelope` 字段，`recipients/key_envelopes` 不出现。两种形式互斥（Load 时校验）。
* **认证**：manifest HMAC 的输入新增一个可选字段 `RecipientsDigest = SHA-256(canonical JSON{recipients, key_envelopes})`，
  只在非空时追加 `"secure-transfer-manifest-recipients-v1"` 域分隔符及摘要。单接收方时该字段为空，
  签名输入与 stage0 逐字节相同。任何人增删/替换某个接收方或其信封都会使 manifest 签名失效。
* `EnvelopeBindingDigest` 计算时同时清空 `key_envelope / key_envelopes / recipients`，避免循环摘要，并保证
  所有接收方信封绑定的是同一个 manifest 主体。
* Receiver 侧：按自己的 `-receiver-id` 在 `key_envelopes` 中找到属于自己的那一个信封并解封；
  若不在 `recipients` 中则拒绝该会话（“not a listed recipient”）。Receiver 只能解开自己的信封。
  内存中的 manifest 不被修改，因此各角色计算的 `manifest.IdentityDigest` 一致。
* Sender 命令行：`-receiver-id r1,r2,r3 -receiver-key-id k1,k2,k3`（逗号分隔，个数必须相同；这些是标识符，不是密钥）。
  公钥来自 `-receiver-public-keyring` 文件（可包含多个接收方的公钥记录）。任何私钥/数据密钥/HMAC 秘密仍只经
  文件路径或环境变量（`-secret-file` / `TRANSFER_SECRET`）传递。

## 2. 分块分发：方案比较与选择

| 维度 | (a) Agent 拉一次，依次推给所有 receiver | (b) Coordinator 把“分块 × 接收方”拆成独立任务（**选定**） |
|---|---|---|
| Sender 出口流量 | 1×（最优） | R×（每个任务单独拉取） |
| 信任归因 | 一个结果含 R 张收据；一张拒收怎么算？需要新的“部分成功”语义 → 要改 `ApplyVerifiedResult` 与 S/O 更新 | 每个任务恰好一张收据，完全沿用 stage0 的“一任务一收据一次信任更新” |
| 故障隔离 | 某个 receiver 慢/宕机会拖住整个任务的租约，阻塞其他接收方 | 每个 (i,r) 独立租约/重试/超时，一个接收方失败不影响其他接收方 |
| 断点续传 | 需要按接收方拆分任务内进度 | 天然按接收方独立：每条 lane 独立检查点 + 独立 receiver ledger |
| 调度灵活性 | 同一分块对所有接收方必须同一个 Agent | 不同接收方的同一分块可由不同 Agent 承担，负载更均衡 |
| 协议改动 | 任务需携带接收方列表，结果需携带收据数组 | 任务/结果各加一个可选 `receiver_id` 字段 |
| 是否触碰红线 | 是（必须新增信任逻辑） | 否 |

**选择 (b)**。决定性因素是硬约束：“每个 receiver 的收据按现有方式进入信任更新，不新增信任逻辑”。
(a) 在一个结果里汇总多张收据，必然要定义“部分成功”如何影响 S/O，等于新增信任逻辑；(b) 让每张收据都是一次
标准的 stage0 结果。代价是 Sender 出口带宽 ×R，这在本原型中是可接受的（见局限 L3，未来可用 Agent 本地缓存
在不改信任逻辑的前提下把拉取降到接近 1×）。

### 实现要点（方案 b）

* **lane**：coordinator 为每个接收方建一个 `scheduler.State`（同一配置、同一 maxAttempts/lease），
  `lane.State.Agents` 全部指向 lane 0 的 map → Agent 的 S/O/EWMA/隔离状态全局唯一；分块状态按 lane 独立。
  心跳只登记一次（登记到共享 map），避免重复更新 EWMA。
* **任务**：`ChunkTask.ReceiverURL = lane.URL`，`ChunkTask.ReceiverID = lane.ID`（新字段，`omitempty`）。
  JetStream 消息 ID 追加 `:rcv:<id>` 后缀，避免不同 lane 同一 (chunk, attempt) 的去重冲突。
  `AssignmentSignature`、capability 的 `AssignmentID` 保持 stage0 格式（receiver 端无需改动）。
* **结果**：Agent 把 `task.ReceiverID` 原样写入 `ChunkResult.ReceiverID`（在 Agent Ed25519 签名覆盖范围内，
  因为签名是对整个结果结构的规范化 JSON）。coordinator 按 `receiver_id` 路由到 lane；未知/缺失的 receiver_id
  在多接收方模式下直接丢弃（记录事件，不进入信任更新）。若收据带 `destination_id` 且与 lane 不符，同样丢弃。
* **Agent 去重**：`TaskDeduplicator` 的键加入 `ReceiverID` 与 `ReceiverURL`，否则同一 Agent 同时承担
  r1/r2 的同一 (chunk, attempt) 会被误判为“同一任务内容冲突”。单接收方时两者为常量，行为不变。
* **并发上限**：`-max-in-flight` 在多接收方模式下是全部 lane 的总租约上限。

## 3. 完成判定

* 每条 lane 独立判定：当 lane 内所有分块到达终态时，coordinator 向该 lane 的 receiver 拉取签名状态
  （`/status`，与 stage0 相同的 HMAC 状态签名、manifest 身份摘要、最终 BLAKE3 校验），通过则该 lane
  `FINAL_VERIFY_OK`，否则该 lane `FINAL_VERIFY_FAILED`。
* 一条 lane 失败（某分块耗尽重试 / 最终校验失败 / receiver 长时间不可达）**只结束这条 lane**，
  其余 lane 继续调度直到各自完成。
* **接收方不可达隔离**：coordinator 每 2 秒探测各 lane receiver 的 `/status`。探测失败时暂停该 lane 的派发
  （不产生新任务，因此不会因为接收方宕机而持续给诚实 Agent 记失败）；连续不可达超过
  `-receiver-unreachable-timeout`（默认 30s）则判定该 lane 失败。这是调度准入层面的开关，不改变信任计算。
* 进程退出码：所有 lane 都验证通过 → 0；否则 1，并打印每条 lane 的结果汇总（`LANE_SUMMARY`）。

## 4. 断点续传

* Receiver：每个 receiver 进程本来就有自己的 ledger/staging（`-ledger`、`-staging-file`），进度天然独立。
* Coordinator：每条 lane 一个检查点文件 `<-checkpoint>.<receiver_id>`（MAC 认证格式与 stage0 相同）。
  `-resume` 时逐 lane 加载检查点，并与该 lane receiver 的签名状态对账（`ReconcileReceiverSnapshot`，与 stage0 相同）；
  某个 lane 的检查点缺失 → 该 lane 从头开始；某个 receiver 对账失败 → 只把该 lane 标记失败，其余 lane 继续续传。
* 共享 Agent 表在续传时取 lane 0 检查点里的 Agent 统计（各 lane 检查点中的 Agent 表是同一个 map 在不同时刻的快照，
  lane 0 每次结果后都会保存，偏差最多是最后一个事件）。
* Sender：stage0 的加密续传状态（`-resume-state`）保存 manifest 与数据密钥，多接收方 manifest 同样适用；
  续传时校验 `recipients` 与命令行给出的接收方列表一致。

## 5. 新威胁：说谎的 receiver

现有设计默认 receiver 可信：收据（accepted/rejected + 原因）是 S（安全信任）的唯一证据来源。多接收方下，
一个恶意/被攻陷的 receiver 可以对诚实 Agent 送来的正确分块签发 `hash_mismatch` 等拒收收据，
从而在**共享的** Agent 信任表中拉低该 Agent 的 S，甚至使其被隔离，进而影响所有其他接收方的分发效率。
同理，一个“装死”的 receiver 会让诚实 Agent 的上传失败从而影响 O（本原型通过“接收方不可达暂停 lane”部分缓解 O 侧）。

**本原型假设所有 receiver 可信，不解决该问题。** 列为局限与未来工作，可能的方向：

1. 交叉验证：同一分块被多个 receiver 接收时，若只有某一个 receiver 拒收而其他 receiver 对同一内容哈希接受，
   则该拒收不计入 Agent 的 S，而计入 receiver 的可疑度（需要新的信任逻辑 → 需导师/作者决策）。
2. 每个 receiver 独立的信任作用域：S 按 (agent, receiver) 维度累积，隔离只在本 lane 生效。
3. 对 receiver 也建立信誉（Receiver Trust），拒收率显著偏离其它 receiver 时降低其收据权重。
4. 结合 provenance-v2（Agent 对实际内容签名 + receiver Ed25519 收据），可事后审计“receiver 拒收了与 manifest
   一致的内容”，为上述机制提供证据。

## 6. 向后兼容

* 只配置一个接收方（coordinator 未给 `-receivers`，或 `-receivers` 只有一项；sender 的 `-receiver-id` 只有一个值）时：
  * manifest：不出现 `recipients/key_envelopes`；HMAC 输入与 stage0 相同；
  * 任务/结果 JSON：`receiver_id` 为空并被 `omitempty` 省略，字节级与 stage0 相同；JetStream 消息 ID 不变；
  * coordinator：走 stage0 原有主循环（未改动其逻辑），检查点文件名不变；
  * Agent：去重键多出的两个字段为常量，行为不变；
  * Receiver：仍读取 `key_envelope`。
* 测试覆盖：`internal/protocol`（单接收方 JSON 不含新字段）、`internal/crypto`（空 RecipientsDigest 时签名与旧签名一致）、
  `internal/manifest`（单信封 manifest 的 AuthFields / 绑定摘要不变）。现有测试一律未修改断言。

---

## 7. 决策记录

| # | 决策 | 理由 |
|---|---|---|
| D1 | 选方案 (b) 分块×接收方独立任务 | 唯一不需要新增信任逻辑的方案；故障隔离与续传天然独立 |
| D2 | 每接收方一个 `scheduler.State`，共享 `Agents` map | 复用 stage0 全部调度/信任代码；保证“同一 Agent 只有一份信任” |
| D3 | 心跳只登记到共享表一次 | 避免 EWMA 预测被重复更新（重复登记会改变预测行为） |
| D4 | 单接收方走 stage0 主循环，多接收方逻辑放在新文件 `cmd/coordinator/multi.go` | 最大限度保证向后兼容，单接收方代码路径零改动 |
| D5 | 新字段统一 `omitempty`；签名中新增摘要仅非空时追加 | 字节级向后兼容 |
| D6 | manifest 中显式 `recipients` + `key_envelopes` 两个并列列表 | 满足“manifest 列出全部接收方”；顺序一致便于校验 |
| D7 | 多接收方模式暂不支持 provenance-v1/v2 策略（启动即报错） | provenance-v2 的 `EvidenceDestination` 是 scheduler 配置中的单一值，支持多目的地需要修改 scheduler 证据路径（属于信任/证据逻辑），列入“需要决策” |
| D8 | 多接收方模式下未携带/未知 `receiver_id` 的结果直接丢弃，不进入信任更新 | 无法归属 lane 的结果不能安全地计入任何 lane；按 stage0 已有的租约超时机制处理 |
| D9 | 接收方不可达时暂停 lane，超时后判 lane 失败 | 满足“一个接收方失败不阻塞其他接收方”，且避免宕机 receiver 持续给诚实 Agent 记 O 失败；属于调度准入，不改信任计算 |
| D10 | capability 的 `AssignmentID` 保持 stage0 格式，不绑定接收方 | receiver/sender 端校验逻辑无需改；代价见局限 L5 |
| D11 | `-max-in-flight` 为所有 lane 的总上限 | 与 Sender 出口带宽预算一致 |
| D12 | coordinator 新参数 `-receivers id=url,id=url`（不含密钥） | 接收方 ID 与 URL 都是公开标识；满足“密钥不出现在命令行” |
| D13 | 续传时共享 Agent 表取第一个成功加载的 lane 检查点 | 简单确定；偏差有界（最多一次结果） |
| D14 | 每个 tick 把各 lane 的待派发分块按 (r1,c0),(r2,c0),(r3,c0),(r1,c1)… 交错派发 | 首版按 lane 顺序派发，实测 r1 会占满 Agent 容量、饿死 r2/r3（续传演示中暴露）；交错后各接收方同步推进。不涉及评分，只改变“向调度器提问的顺序” |
| D15 | 调度开始前对每个 receiver 同步探测一次 `/status` | 避免“启动时就不可达的 receiver”在第一次探测完成前收到任务；端到端测试中暴露的竞态 |
| D16 | 多接收方 lane 内部对待派发分块排序（stage0 是 map 顺序） | 可复现、便于日志对照；单接收方路径未改 |
| D17 | 不修复已发现的 stage0 receiver ledger 上限问题（见 REPORT “需要决策”） | 属于基线 receiver 资源记账行为，修改会影响正式实验可比性；演示改用分块数 ≤64 的参数 |
| D18 | 心跳/结果校验在 `multi.go` 中复制了 stage0 闭包的检查顺序（而非重构 main.go 的闭包） | 重构会触碰单接收方路径；复制保证 stage0 路径字节级不变，代价是少量重复代码 |
| D19 | lane 收到 `failed`（传输失败）结果后立即同步探测该 receiver；不可达则立刻暂停 lane | 首版只靠 2s 周期探测，演示中 receiver 被杀后诚实 Agent 在暂停前累计 20 次上传失败（O 降到 0）；即时探测后降到约 2 次。结果本身仍按原逻辑进入信任更新，只是更早停止派发 |

## 8. 已知局限（摘要，详见 REPORT.md）

* L1 receiver 被假设可信（第 5 节）。
* L2 provenance-v1/v2 策略在多接收方模式下未支持（D7）。
* L3 Sender 出口带宽为 R×；未实现 Agent 侧分块缓存。
* L4 共享信任表意味着一个接收方链路问题导致的超时仍会计入 Agent 的 O（不可达暂停只覆盖“整台 receiver 不可达”）。
* L5 legacy HMAC 收据不绑定接收方身份（所有 receiver 共享 HMAC 秘密）：恶意 Agent 理论上可把 r2 的收据冒充 r1 的；
  该 lane 最终的签名状态校验会失败（被检测到，但不能被预防）。capability 同样不绑定接收方。
* L6 `transfer-batch`、`transferctl` 控制台等外围工具未适配多接收方。
