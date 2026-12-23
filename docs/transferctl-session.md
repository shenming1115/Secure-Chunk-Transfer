# 多接收端会话观测面板

`transferctl session` 是现有 console 的只读会话视图，支持实时观察和离线回放。HTTP 入口复用 console 的显式 loopback 限制、Host/Origin 校验、token 登录、HttpOnly/SameSite cookie、CSRF 及 CSP。页面资源通过 Go embed 打包；浏览器只访问面板自身，不连接 Receiver 或外部资源。

界面默认英文、浅色中性主题，四个视图为 `Overview`、`Timeline`、`Agents`、`Events`。也可选择深色或跟随系统。第四轮重做视觉和交互，第三轮会话 TTL、显式终端 token、公开导出和本机 ZIP 回放功能保留。本文件及操作说明保持中文。

## 启动和登录

准备一个独立的随机登录 token 文件，Linux 权限 0600；不要复用 transfer secret。已有 console 的 token 文件格式为 32 字节随机数的无填充 URL-safe base64。token 只由登录接口验证，不出现在状态响应、日志或 URL 中。Windows 请用只允许本账户和 SYSTEM 的私有 ACL。

实时模式：

```sh
transferctl session --events /private/session/events.jsonl \
  --checkpoint-dir /private/session \
  --listen 127.0.0.1:8788 --control-token-file /private/session/view-token.txt
```

可选 `--receivers r1=http://127.0.0.1:9101,r2=http://RECEIVER:9101`，从面板进程发出 GET `/status?session_id=...`。每个请求总超时 2 秒，不使用代理、不跟随重定向；观察值与 Coordinator 的终态分开展示。即使 Receiver 声称已完成，也不会把 Coordinator 的失败结果改成 verified。沿用的 status HMAC 绑定共享密钥和 session，不包含 Receiver ID；这里的 MAC 通过不是独立的 Receiver 身份认证。

回放模式：

```sh
transferctl session --replay /private/scenario-runs/SCENARIO \
  --receipt-file /private/scenario-records/SCENARIO.receipt.json \
  --hosts-file /private/scenario-records/SCENARIO.hosts.json \
  --control-token-file /private/session/view-token.txt
```

回放禁用 Receiver 网络来源。回执路径须指向公开的运行回执，不接受私钥或凭据文件。默认也读取会话目录内的 `run-receipt.json`。回执注入时间并不属于事件哈希链，页面提示其来源。

任何非 loopback 监听地址均被拒绝。远程访问通过 SSH 隧道：

```sh
ssh -L 8788:127.0.0.1:8788 -p 53808 root@DC
```

随后访问 `http://127.0.0.1:8788`，在登录框输入独立 token。8788 与原 batch console 的 8787 分开。页面没有暂停、重试、隔离、停止等控制接口；POST 仅用于登录和带 CSRF 的登出。

### 登录有效期与持续场景

`--session-ttl` 默认 `8h`，`--session-idle-timeout` 默认 `2h`，分别要求大于零且不超过 `24h`。前者是绝对寿命；后者是距上次成功认证请求的时间。页面自动刷新算活动，不能延长绝对寿命。TTL 或空闲超时到期均返回 401，需重新登录。cookie 仍为 HttpOnly、SameSite=Strict；CSRF、Host/Origin 校验和登录限频继续生效。每个进程有随机 nonce，进程重启后即使 token 文件不变，旧 cookie 也返回 401；原 batch console 的 12h 行为未改。

demo 的新 live 面板采用 `--follow-dir BASE`，只读固定的 `BASE/session-view-current.json`。文件只有 `schema=capstone-session-follow-v1` 和 `scenario_id`；进程从 BASE 下推导对应 events、checkpoint、hosts 和公开回执路径，不接受指针中的任意路径。demo 在新场景 push 后原子更新此指针；面板进程、cookie 和 CSRF 状态不变，新的证据模型独立开始，旧事件不混入新场景。持续面板由第一次启动场景中已经核对过 SHA 的二进制运行，PID/exe/cwd 仍留在该场景；后续场景没有偷偷替换程序。源码升级需要操作者显式停止并重启面板，此时需要重新登录。

`demo.py dashboard --show-token`，或 `demo.py scenario normal --dashboard --show-token`，有意允许 Python 在当前可信 DC 终端输出一次 token，带警告和分隔线；默认关闭，重定向的 stdout 被拒绝。它只用于操作者独占终端，不应录制或共享终端。值不进入 URL、回执、子进程 argv、dashboard 日志或 collect。显式再次调用此选项属于操作者再次请求显示一次，不是自动重复输出。

### 本机 ZIP 离线回放

在 DC 上由操作者导出公开证据：

```sh
python3 demo.py [原有基础配置参数] export-session SCENARIO --out /private/exports/SCENARIO.zip
```

把 ZIP 和匹配系统的 `transferctl` 复制到操作者电脑，再运行：

```sh
transferctl session --replay-zip SCENARIO.zip --listen 127.0.0.1:8788
# Windows 的程序名为 transferctl.exe，参数相同。
```

这个离线模式不需要隧道，也不能启用 `--receivers` 网络来源。没有提供 `--control-token-file` 时，程序为本进程在内存中生成独立随机 token，并在启动终端显示一次；这是操作者本机 loopback 场景中明确允许的例外，不会自动写 token 文件或证据。不要重定向、录制或共享这段终端输出。提供私有 token 文件时沿用原有行为，不打印其内容。没有 `--secret-file` 时只检查事件链，界面明确显示 `MAC not verified`；只有显式提供自己的私有 MAC 文件才校验 MAC。

导出白名单只包含该场景的原始 events、三条 lane 的 checkpoint、公开 manifest 头部投影，以及公开场景回执和 hosts 的最小投影。事件和 checkpoint 不重新序列化，保留其哈希链和 MAC 字节；manifest/hosts/回执仅保留面板需要的公开字段，去掉 envelope 等非必要内容。场景目录中正常存在的 transfer-secret、私钥等非白名单文件不会被列出或读取；把它们加入导出候选名单，或把私有字段混入选中的公开 JSON，会被拒绝。未知字符串不可能仅凭黑名单被可靠判定为秘密，签名原件中的任意文本仍须由既有页面投影和 redact 限制展示。

ZIP 使用 `scenario-runs/ID/...`、`scenario-records/ID.hosts.json` 和 `ID.receipt.json` 布局，附 `session-export.json` 和 `SHA256SUMS`。导入先验证全部路径、类型、唯一性、清单、大小及 SHA，再写入本进程创建的私有临时目录；拒绝路径穿越、符号链接、Windows reparse point、大小写冲突、额外成员、私有内容和错误哈希。最多 64 个文件、96 MiB 解压总量、events 32 MiB/20,000 行、其他单文件 8 MiB。输入 ZIP 不修改，正常退出清理私有解包目录。文件 SHA 只能检查传输身份，不能替代事件链或 MAC 的来源验证。

## 数据与精度

- 原始事件通过现有严格 JSON 解码器解析。事件链使用 `metrics.ComputeEventHash`，MAC 使用与 evaluation 相同的 `metrics.VerifyEventMAC`。`--secret-file FILE` 显式提供可选 MAC 密钥；不从参数明文或环境变量读取秘密。不提供密钥时，明确显示 MAC 未校验。链断裂会显示第一处断点，不能显示整体“已验证”。链通过只表示读到的记录互相一致；MAC 未校验不表示来源已经认证。
- 增量 tail 保留半行，检测文件身份变化、截断及已读前缀被修改。截断或无法接续的历史会标记不完整。沿用 replay 的 32 MiB / 20,000 行上限，另外限制单行 8 MiB；达到上限明确提示，不能把部分记录当作完整会话。
- live 可以在 Coordinator 创建 `events.jsonl` 之前启动。此时返回空快照并显示等待日志创建，不报 HTTP 错误，也不显示完整性已验证。文件出现后继续增量读取；已经读取过的文件消失时保留已有统计，并将历史永久标为不完整。replay 的源文件缺失仍然报错。
- checkpoint 只读解码，不调用会恢复 lease 或信任状态的 scheduler 恢复入口。提供 MAC 密钥时校验 checkpoint MAC；checkpoint 与事件有独立的来源标注。
- S/O 来自 assignment 的 decision / causal trace、状态转换事件、checkpoint 和显式快照。它们是当时已存储的精确值；曲线连接已有采样点，crosshair 只取最近的已记录观测，不根据结果重新计算或插值。第四轮将相同圆点合批为 SVG 路径，保留每个坐标，测试逐项核对所有圆点和曲线顶点；没有样本时不画曲线。
- `coordinator -trust-snapshot-interval 2s` 只在多接收端路径记录 `agent_trust_snapshot`，并补充 lane pause/resume 观测标记。默认 `0` 不创建观测 ticker、不增加事件，保持原默认事件流。单接收端路径没有新增观测逻辑。demo 显式使用 2 秒。
- completed、重试、超时及过期结果保留原有分类。chunk 0 按事件类型恢复其被 `omitempty` 省略的索引；attempt 历史包含各 lane 的派发和迟到记录，迟到结果不会追认为完成。
- 状态转换原因来自原始事件的顶层 `reason`，不从相邻失败推测。真实 malicious fixture 中 a4 第一次降权的值为 `security_evidence:hash_mismatch`；旧投影因为禁止冒号而将它变成 `unknown`。本轮只放行调度器已有的 `security_evidence:`、`operational_evidence:`、`security_failure_during_probation:` 与其后单个合法原因码，继续拒绝任意路径和自由文本。未记录或不能安全展示的原因显示 `not recorded`。
- 页面只序列化白名单 DTO，并复用现有 redact/ID 缩写处理。路径、原始错误字符串、签名、MAC、私钥、envelope 和载荷不会进入页面。Receiver OS 是公开辅助信息，来源与回退规则见下节。

## Receiver OS 元数据

Receiver 行和 Flow 标签显示 OS 类型 `linux` 或 `windows`，不根据版本字符串推断类型。来源按以下顺序处理：

1. 显式 `--hosts-file FILE` 指定的场景 hosts 快照；未指定时，自动查找 `scenario-runs/SCENARIO` 同级的 `scenario-records/SCENARIO.hosts.json`，再查会话目录的 `hosts.snapshot.json`、`hosts.json`。
2. 显式 `--read-only-file FILE` 指定的只读检查回执；未指定时依次查会话目录的 `read-only.json`、`read-only-receipt.json`、`check-receipt.json`。接受 `demo.py check` 的 `{read_only:true, hosts:{...}}` 结构，也接受登记回执中的 `host_id` 与 `read_only_check`。只读检查必须成功才能使用。
3. 两类来源都没有可用值时显示 `not recorded`。

hosts 快照优先确定类型；只读检查补充缺失类型和版本。如果两者冲突，保留快照类型、忽略冲突的版本，并显示元数据冲突提示。`product_name` 作为悬停提示保留原文；例如 Windows 11 回报 `Windows 10 IoT Enterprise LTSC 2024` 时不会改写为 Windows 11。合法的 `Debian GNU/Linux 13 (trixie)` 也保留原文。

元数据文件每份上限 1 MiB、每份最多 32 个主机条目；拒绝重复 ID、重复 JSON 字段、符号链接和链接祖先。仅投影合法 ID 对应的 OS 与有限长度的产品名称，账号、IP、工作目录和任意原始错误不进入页面。元数据属于未签名的公开上下文，不影响事件链/MAC 徽章、lane 终态或证据分类；手动指定的文件必须是公开 JSON 回执。

## 诊断提示

规则只给出“可能 / 建议检查”，不生成新的归因或信任证据。每条提示链接到对应事件：

1. 一条 lane 至少 10 次 `write_failed`：检查 Receiver 存储和资源预算。
2. 至少两条 lane 在相同的非零完成块数开始大量 `write_failed`：检查随规模增长的资源上限。
3. lane 首个失败早于回执中的故障开始：先检查注入前的事件。
4. 同一 agent，或一个十秒时间窗内，至少 3 个超时/过期记录且占此类记录的一半以上：检查该 agent 和对应时间段。
5. 连续降权至少 30 秒，尚未观察到隔离：检查长期退化及证据类型。

这些门槛只影响观察提示，不参与传输调度或信任计算。

每次快照都返回这 5 条已执行规则及其说明。第四轮没有命中时用一行显示 `5 checks · none triggered`，可展开 `Details` 核对全部规则；可访问名称仍说明 evaluated rules 的数量。没有命中只表示当前已加载证据未达到规则条件，不能据此排除所有故障。

时间线中 rejected、failed、timeout、stale、unrouted 等非 completed 区段具有最小可见高度，保证每秒 1–2 次拒绝也能被看见；悬停和计数仍使用原始整数。最小高度属于显示处理，不增加结果数，不改变柱子的悬停计数、attempt 历史或诊断输入。

## demo 集成

构建脚本同时产生 Linux/Windows 的 `transferctl`。在 DC 上运行 `demo.py dashboard` 观察当前会话；`demo.py dashboard --replay SCENARIO` 直接使用该场景 DC 子目录内的 `transferctl`，依据该子目录的 push 回执核对 SHA。基础工作目录无需重新 push；启动回放面板不访问 r2/r3，也不放宽已有文件的拒绝覆盖规则。token 始终在基础私有目录内，默认不打印；只有本轮明确启用 `--show-token` 且 stdout 是操作者终端时才显示一次。

使用 `demo.py scenario normal --dashboard`、`malicious --dashboard` 或 `kill-r3 --dashboard --after-chunks N` 时，场景创建私有 DC 子目录、完成 push 后，在 run 开始之前启动 live 面板，指向该子目录并打印 SSH 隧道和 URL。可照旧使用 `--source FILE` 或 `SRC` 选择公开源文件。场景结束后保留面板，方便继续查看；`demo.py stop` 或 `demo.py dashboard --stop` 按本工具保存并核对身份的 PID 停止面板。具体公共参数及操作顺序见 `deploy/demo/README.md`。

## 第四轮视觉与交互

设计变量、颜色、字号、间距、组件和信息层级见 [一页设计系统](transferctl-session-design.md)。默认浅色，中性灰底，一个低饱和强调色；深色使用同一语义和足够对比。没有渐变、发光、玻璃效果、卡片堆叠或装饰性三维几何体。页头不超过 56px，导航 176px，可折叠；完整性只占一个标签，点击查看全部校验细节和读取警告。哈希链断裂时该标签醒目标红，不能宣称完整性已验证。

Overview 从上到下只有一个可点击状态条、Flow、Receivers 表和可展开诊断。Receiver 行可以展开自己的迷你时间线；S/O 及摘要只按既有准确记录显示。信任值两位小数；时间使用 HH:MM:SS.mmm，完整 UTC 日期在悬停提示；ID 和哈希仅显示前八位并可复制，字节以 KiB/MiB 表示。被明确标为 Sanitized event projection 的取证投影保留 API 原值，不改写里面的时间、计数或证据。这不是原 events.jsonl 整行；当前只读 API 没有暴露的字段不会从别处读取或补造。

Flow 使用固定 OrthographicCamera、等大扁平圆盘、Security Trust 环与 Receiver 进度环，没有自由旋转。Sender 连线很淡；agent→Receiver 只在实际出现结果后画边，粗细与分段来自所记录的流量和类别。标签在节点外侧。鼠标和键盘均可选择节点/边，跳到 Events 并带过滤条件；平移、缩放和复位只改变观察范围。WebGL2 不可用或启用 prefers-reduced-motion 时，SVG 画出相同布局、边、环、状态和标签，减少动态模式不播放粒子。

回放支持滑块、播放/暂停及 1×/4×/16×。Overview 的 Flow、状态条与 Receivers 表使用同一个只读时间游标投影，避免历史 Flow 与终态数字混杂。只能根据该时间之前的记录显示状态；历史 failed chunk 总数等没有准确证据的字段显示 not recorded，不能当零处理或从未来 checkpoint 反推。末尾直接与既有 API 汇总逐项对齐。Timeline、Agents、Events 和诊断仍分析完整已加载证据，时间范围明确标注，不会修改传输结果。

粒子只来自明确类别的真实结果事件，未知/空状态不映射成 timeout。2.2s 窗口最多 192 个确定性等距样本，显示 showing N of M；计数不采样。rejected 粒子停在 Receiver 前变红淡出，timeout 在中途淡出。静态末尾仍显示真实流向、类别分段与隔离/失败状态，不依赖动画才能理解。索引按实际事件建立，帧循环只移动 InstancedMesh；不伪造传输事件或改变证据分类。

Timeline 每条 Receiver 一行，completed 是细柱，rejected/failed/timeout 使用菱形/方块/圆点，一个结果也可见；悬停显示原计数。顶部轨道显示真实故障、lane 与 agent 状态、共享网络标记。拖动框选或滚轮缩放，双击复位；点击筛选 Events。Agents 按行显示两条 0–1 曲线、0.80/0.55 参考虚线和状态变化，悬停/键盘同步 crosshair 的值只取最近已记录采样并注明观测时间，不插值、不新增信任计算。

Events 使用固定 32px 虚拟行；lane、agent、chunk、type、reason、文本与时间范围进入 URL，支持分享和后退。点击或按 Enter 打开右侧详情，包含跨 lane attempt 历史和当前脱敏 API 事件 JSON。输入框、选择、行、时间标记与 Flow 的功能都有键盘入口。快捷键 1–4 切换视图，/ 搜索，回放左右键步进、Space 播放/暂停，Esc 关闭详情，? 查看说明。

Presentation mode 隐藏导航与次要信息，字体放大 1.25 倍，保留首屏 Flow 和状态条，供 1920×1080 投影使用。窄窗采用响应式布局，不依靠缩小文字或整页横向滚动。loading 预留骨架布局；live 更新保留已有 DOM 行，不整页替换，切换视图不重新读取已经加载的数据。

three.js 继续固定官方 npm 0.186.1/r186，原样内嵌 WebGL 模块与 core；不引入额外加载器、字体、纹理、模型或网络资源。两份上游 JS 共 2,120,885 字节，MIT 原文 1,081 字节。实际全部运行时 JS/CSS 与总资源大小、完整 SHA 见第三方声明和交付资源审计。axe-core 固定 4.14.0/MPL-2.0，仅作为 vendored 本机浏览器测试资源，不进入运行面板；测试从同源注入，不放宽 CSP，不连接 Deque 或任何外部服务器。[来源与许可证](../THIRD_PARTY.md)均随源包保留。

第四轮 v2 的历史结果：本机 Windows/Chromium SwiftShader 完整浏览器第16次为 FAIL，真实512块 replay 冷启动3.922s，同进程缓存后1.262s。首次 `/api/status` 读取占主要时间，当时没有修改数据加载。四次16×回放56.37–58.37fps，20,000行搜索至下一次绘制15.5ms，CLS约0.00051；视图切换有一次33.3ms帧间隔，26次axe扫描无serious/critical违规。原始失败记录保留；这些历史数字不能替代第四轮 b 的新测量，也不代表真实DC部署表现。

第四轮 b 保持上述信息架构，收尾诊断、Flow和图表。诊断默认一行折叠摘要，每条规则最多一个分组，标题包含原始命中数；展开先显示至多三组，其余在 Show all 内。每个 agent/时间段命中保留独立的 View evidence。若同一时间段中记录了 Receiver 不可达或lane暂停/失败，集中超时提示补充“may be caused by an unreachable Receiver rather than the agents”；只增加上下文，不改变规则是否命中，也不归责 agent。

Sender仅标注 source，不画未记录的下载边。三列均分、左右留白对称；S仪表使用完整底环和状态色精确弧长，边宽按结果数量平方根映射。Agents曲线保留全部准确样本顶点，常驻采样圆点移除、悬停再显示，O用虚线，转换标记独立于曲线。Timeline使用分开的Fault/Agent/Lane/Network轨道和整数秒刻度。状态条使用统一间距，导航顶部只保留折叠按钮。

进程启动即在后台预读；原有增量tail、哈希链/MAC及历史前缀篡改检查仍执行。`GET /api/loading` 需要与status相同的登录，返回公开的阶段、百分比、字节进度、ready/refreshing、上一完成快照的时间/代次。成功的 `/api/status` 字段和含义不变；首次完整验证之前返回503，不把未完成的数据标为已验证。缓存只发布完成的快照；刷新时界面明确指出显示上一完成快照，验证错误会使缓存失效。关闭进程时后台读取取消并等待退出。

相同验证结果只缓存一代脱敏后的结构及内容SHA，减少重复JSON脱敏；每轮仍读取并验证历史前缀、checkpoints和其他证据。观测时间和lane耗时按原公式重新计算；无法保持完整脱敏语义时回退原路径，取消、读取错误或关闭会清除缓存。页面的曲线、筛选项和虚拟事件行按数据、实际布局及选择状态失效，滚动和窗口/导航/演示布局变化会重新测量，不抽掉精确样本。首页可交互后，隐藏图表按实际内容宽度分成空闲任务准备；若操作者先打开视图，则直接按当前快照绘制。静态Flow重新显示时保留相同投影并重绘画布，隐藏期间的尺寸或演示布局变化仍会失效。浏览器历史记录在DOM显隐变更之前写入，减少保存滚动几何时的同步布局。

第四轮 b 验收：首个可见骨架<500ms；真实数据可交互耗时另行实测，<1.5s是目标，不以预热后的导航冒充首次解析。视图切换和16×回放保留所有帧间隔，按最近秩计算p95≤20ms、p99≤34ms；报告浏览器、渲染后端、冷/热边界及瓶颈。最终原始输出及截图以本轮交付回执为准，不引用历史结果充数。

静态骨架先绘制，Flow模块在双requestAnimationFrame之后才动态加载；CSP仍为同源脚本。冷启动测试分别报告浏览器空白页/合成器就绪、应用导航到骨架、应用导航到可交互、模型创建到可交互四个边界。新建完整Chromium进程后立即导航的历史测量超过500ms，记录保留；空白页就绪后再首次请求应用的结果不能冒充新浏览器总启动时间。模型从浏览器启动前开始读取，不预调用Snapshot或status。性能验收使用新开的完整Chromium硬件渲染进程，保留软件渲染失败和全部慢帧；结果不代表所有设备均能达到同一帧时间。

隐藏视图使用浏览器原生的 `content-visibility: hidden`、零高度和裁剪溢出保留渲染状态；内容不会参与绘制、聚焦、命中测试或无障碍树。原有虚拟表格的八行overscan、全部事件索引、计数和滚动高度不变。浏览器验收另外核对隐藏控件不能聚焦、不会进入无障碍树，以及视图切换后的滚动位置、选择和缓存失效。

## 测试与已知限制

`internal/transferctl/testdata/session/provenance.json` 记录原始公开日志来源和 SHA。normal、blackhole、before84 是 fix4b 实跑原件；malicious 是上一轮本地 v3/Merkle-root 三 lane、4×2 worker、128 块的真实运行，a4 三次 hash_mismatch 后被隔离，三条 lane 都 verified。fixture 压缩不改写事件或哈希链。

第二轮已运行的 `TestSessionLiveGrowingEvidenceRound2` 启动真实本地 NATS、三条 Receiver lane、4×2 worker 和 128 个 v3/Merkle-root 分块，在 Coordinator 写入增长日志期间持续读取模型，并让 headless 浏览器使用页面的两秒刷新。定向实跑中模型记录 249 次增长观察、浏览器记录 21 个不同增长状态；刷新无错误，无重复序号，最终 3/3 verified。关闭后的 live 与新建 replay 的 lane 统计、事件、attempt 和逐秒时间线相同，事件链与 MAC 均通过。这是本机集成验证，不代表本轮连接或部署了真实 DC。

测试覆盖 tail 半行/轮转/截断/历史修改、篡改与删除行、MAC、统计、attempt、每条诊断规则正反例、鉴权、只读接口和浏览器离线渲染。大型真实 5 秒 lease 集成沿用 `!race`，避免插桩改变时序；观测逻辑、模型及哈希原语另跑 race。原有源码的 CRLF 基线不作全库重排，改动过和新增的 Go 文件按 LF 规范化后要求 gofmt 为空。

历史日志未记录的 pause/resume 和共享网络事件不能准确补造。没有 secret 时不能认证 MAC。读取上限后的时间范围不可见，完整取证应保留原始日志。Receiver ledger 的全量重写策略、在途取消协议、lease/上传预算关系均未改动。原始全仓 `gofmt -l` 中292个历史CRLF文件保持原字节；第四轮 b 的格式验收采用“改动文件为空、全仓只读LF视图为空”，原始全仓差异仍照实记录。工具没有连接真实服务器或部署本轮候选。
