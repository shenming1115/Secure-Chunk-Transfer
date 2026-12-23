# 纯静态会话回放站

本轮只交付本地构建产物和操作说明，没有登录 Cloudflare、读取其账号凭据、部署站点或连接 DC。目标域名为 `replay.shenming.my`；下面的发布步骤由操作者审查后自行执行。

## 数据与完整性的边界

静态站与 `transferctl session` 共用前端渲染、Flow、Timeline、Agents、Events、主题、presentation、键盘快捷键及 2D 降级。构建时移除登录、实时轮询及写请求适配器，替换为只读取站点内 JSON 的适配器。静态站不启动 Go 服务，也不请求 DC、Receiver 或外部资源。

公开数据采用“原始校验声明 + 去敏感后的派生链”，不发布原始日志。`publish-replay` 在 DC 本地用文件中的传输密钥验证完整原始事件链和 audit MAC；任一失败、截断或不完整就拒绝导出。它复用既有 SessionModel 生成观测投影，严格选取公开字段，替换运行/assignment 等标识，删除地址、主机名、账户、路径、密钥与 envelope 等无关内容。r1/r2/r3、agent 别名、分块、attempt、时间、精确计数和已记录的信任数值保留用于回放。

每个去敏感事件有确定的 payload 字符串，派生链使用 SHA-256 将上一项摘要和当前 payload 连接；实际序列化及分隔符见 `public_replay.go` 和浏览器验证器。浏览器验证的是这条**派生公开链**，不是已经删除原字段的原始链。导出声明还绑定 snapshot 的 SHA-256、派生链首尾、原始事件数和首尾摘要、校验时间，并以本次导出临时生成的 ECDSA P-256/SHA-256 密钥签名。私钥只在导出进程内存中，未压缩公钥和固定长度 r∥s 签名以十六进制进入包，验证器只接受明确的 `ECDSA_P256_SHA256` 算法标识。

此签名是导出进程的自签声明，并无独立可信发布者身份：能发现包内局部修改，不能阻止攻击者重新生成整个包和一把新签名密钥。要核对来自本次正式交付的包，另外比较审查方保存的 ZIP/SHA 清单。页面所示 “MAC verified at export time” 是签名声明中的导出时结论，浏览器没有 MAC 密钥，也没有重新验证原始 MAC。只有浏览器派生链、snapshot 摘要、声明签名全部通过，才显示相应验证标签；失败则醒目拒绝回放。

选择 P-256 是基于实际浏览器兼容性测试：本机 Chromium 136 的 SubtleCrypto 拒绝 Ed25519。最初候选因此如实拒绝回放；没有开启实验开关或跳过签名检查。原始事件的 MAC 和系统协议都未更换，此处只改变公开导出声明的签名格式。

仓库公开 fixture 的四个场景来自真实本机集成运行，用于回归测试；这不代表当前已发布站点的数据来源或场景数量。已发布站点使用操作者在 DC 上另行导出、审查的真实场景。日期取各自原始记录，OS 只展示来源确实记录的类型，不为演示补造 Windows 或版本信息；本轮不重新导出现场数据。

## 本地构建和预览

交付 ZIP 中的 `site/` 可以直接静态托管。重新构建读取已有的 `site/data/`：

```sh
bash deploy/demo/build.sh static
```

也可从另一份已生成的公开数据源构建到新的目录：

```sh
bash deploy/demo/build.sh static --data-source /path/to/public-data --out /path/to/site
python3 -m http.server 8080 --bind 127.0.0.1 --directory site
```

访问本机 `http://127.0.0.1:8080`。`http.server` 本身不解释 `_headers`；浏览器安全测试使用实现等价响应头的本地测试服务器，不能把普通 `http.server` 当作 CSP 测试通过的证据。HTTPS 部署及现代浏览器 loopback 是 Web Crypto 的安全上下文；签名 API 不可用时拒绝显示通过，不降级成未验证的成功。

构建先在旁边的私有 staging 中完成，逐文件按白名单和内容扫描后才发布新目录；出现敏感信息、未知路径、符号链接或校验失败时不生成新的可部署产物。已有有效目录保留，失败 staging 不作为站点输出。不要把原始场景目录或 export-session ZIP 直接复制进 `site/`。

若从源码重新生成交付所用的四份 fixture，使用本轮新构建、位于完整 dist 中的本机二进制；下面仅验证仓库里固定 SHA 的公开本机日志与公开演示认证值，不读取现场数据：

```sh
python3 scripts/generate-public-replay-fixtures.py \
  --transferctl deploy/demo/dist/linux/transferctl \
  --site /private/fixture-site \
  --evidence /private/fixture-build.json
```

Windows 本机对应参数是 `deploy/demo/dist/windows/transferctl.exe`。输出报告必须位于 site 外，已有场景不会被静默覆盖。该命令会生成四个场景并完成全站扫描，随后可用 `build.sh static --data-source /private/fixture-site/data --out site` 在新的目录重建。

## 在 DC 本地添加场景

本轮增加一次性多场景发布：`publish-replay --batch-file publish-batch.json`。文件使用 `capstone-publish-batch-v1` schema，每项包含准确场景 `id`、`title`、`description`、`kind`（`demo` 或 `debugging-case`）及 `order`（0 正常、1 恶意 agent、2 Receiver 故障、3 调试案例）。所有场景先在私有 staging 中完成原始认证与导出，再一次性扫描、发布完整站点；中途任一场景失败不会留下半批新站点。既有单场景参数仍可用，额外接受 `--kind` 和 `--order`。

完整操作者步骤、各步预期输出、失败后的停止和重试要求见 [静态发布操作说明](transferctl-static-publish.md)。该文档只保留在 `docs/`，构建不再生成 `site/PUBLISH.md`。构建固定生成 `site/404.html` 供静态宿主处理不存在的路径，并由全局 `_headers` 提供同样的 CSP。`site/config.json` 只允许固定 schema 及 `report_url`、`source_url`；默认空值不显示相应链接。配置地址仅接受无用户信息、端口、查询参数或片段的公开 HTTPS DNS 地址，仍接受全站敏感内容扫描，不能当成绕过扫描的通道。作品集链接固定为 `https://shenming.my`。重建时保留已有、已通过校验的配置。

列表按公开的 `order`、场景 ID 排序，并明确标注调试案例。老目录没有叙事字段时，仅根据去敏感 snapshot 已记录的终态、隔离状态和存储诊断补充 catalog 元数据；不会从私有目录名或用户文字推测，也不修改三份已签名的场景内容。原始场景仍需由操作者核对，不能把自动分类当成事实认定。

先把本轮新构建的 `transferctl` 与 demo Python 工具复制到 DC 上由操作者管理的本地目录，核对完整 SHA；旧第四轮二进制没有新导出命令。以下命令只读当前主机的已保存会话，不创建 SSHTransport，也不访问其他主机：

```sh
python3 deploy/demo/demo.py \
  --hosts /private/hosts.json \
  --known-hosts /private/known_hosts.demo \
  --identity-public /private/dedicated.pub \
  --dist /private/new-dist \
  publish-replay SCENARIO_ID \
  --title 'Receiver failure isolation' \
  --description 'Two healthy lanes complete after the third Receiver becomes unreachable.' \
  --site /private/static-replay/site
```

顶层兼容参数中的 known-hosts 和公钥选择器不用于此本地子命令；不会从它们建立连接。传输密钥只以本地文件供校验使用，不放进参数值、站点、回执或日志。公开标题和描述同样需要通过敏感信息扫描，不能把 IP、账户或路径写进它们。发布目录包含公开 snapshot、派生事件及 `export-attestation.json`，`data/index.json` 是场景列表。

更新时保留原审查包，先在新的私有 site 目录导出、预览并重新扫描，通过后再自行部署。不要覆盖未审查的同 ID 场景。下线时在私有副本中同时移除该场景条目和对应数据目录，重新完整构建、扫描和部署；不要只隐藏首页链接而保留可直接访问的数据。旧 URL 的 CDN 缓存可能继续存在，应在 Cloudflare 后台确认缓存和旧部署的保留策略。

## 发布前检查

扫描覆盖整个 `site/` 的所有文件和相对路径，不仅检查 JSON。IPv4/IPv6、指定地址前缀、AS 标识、账户、绝对路径、凭据词、私钥标记及长 base64 均是阻止项。JSON 还需满足精确公开 schema，未知文件或字段不能靠扩展名放行。第三方及共享代码如存在非敏感语法命中，只允许经过固定源身份核对的精确白名单，不能泛化忽略 vendor 或整个代码目录。扫描报告放在站点外随证据交付。

公开数据还按上下文校验每个字段：lane/agent 使用固定别名，账户和主机详细信息不进入包，状态、原因、诊断文案、时间及摘要都有明确格式。目录标题和说明是操作者自行编写的公开文字；扫描能拒绝地址、域名、账户格式和敏感标记，但无法自动判断一个普通单词是否恰好是某人的姓名，因此发布前仍需人工逐字审阅这两个字段。

确认场景终态和原始 live 投影逐 lane 一致，回放页面明确标为 recorded/not live，签名边界说明可见。确认站点中没有原始 manifest/envelope、hosts 配置、私钥、源文件、接收输出大文件、登录入口、外部字体、分析脚本或外部请求。

## 操作者自行部署到 Cloudflare Pages

本轮没有运行下面任何命令，也不提供或收集 Cloudflare 登录信息。操作者使用自己的本地 Wrangler 登录环境，先创建 Direct Upload Pages 项目 `transfer-replay`，再执行：

```sh
npx wrangler pages deploy site --project-name transfer-replay
```

目录内的 `_headers` 为静态响应提供 CSP、nosniff、no-referrer、Permissions-Policy 和数据缓存策略。不要给项目添加 Functions 或 Worker 来承接这些路径，否则必须重新审查响应头和纯静态边界。Pages 对 `_headers` 的规则见[官方说明](https://developers.cloudflare.com/pages/configuration/headers/)，部署命令见[Wrangler Pages 文档](https://developers.cloudflare.com/workers/wrangler/commands/pages/)。

在 Cloudflare 后台进入 Workers & Pages → transfer-replay → Custom domains → Set up a domain，添加 `replay.shenming.my`，按后台提示完成该 zone 的 DNS 和证书配置，待生效后核对 HTTPS、CSP 和实际发布的场景。该步骤需由拥有 `shenming.my` 的操作者执行；参见[自定义域名文档](https://developers.cloudflare.com/pages/configuration/custom-domains/)。更新、添加或下线场景均重新完整扫描并部署整个 site，不上传私有数据目录。

## Live view on demo day（仅设计说明）

Cloudflare Tunnel 可以将本地 HTTP origin 映射到自有域名，Access 可使用邮件一次性验证码并只允许指定邮箱。若以后单独审查 Live 代理方案，应先创建并启用 Access 的 self-hosted application `live.shenming.my`，配置 OTP 登录方式和精确邮箱 Allow 策略，拒绝其余访问，再配置命名 tunnel 指向 DC 的 `http://127.0.0.1:8788`，末尾配置拒绝其他 hostname 的 catch-all。凭据由操作者安全保管，本工具不接收；不在命令参数中放 tunnel 凭据。

**当前兼容性限制：这不是现成可用的部署方案。** 现有 transferctl 同时要求 loopback RemoteAddr、精确 loopback Host，以及 POST 的精确 loopback Origin。直接访问 `https://live.shenming.my` 会触发 Host/Origin 拒绝；单设 Tunnel 的 `httpHostHeader` 仍不足以让登录工作。本轮不改这些校验，不指导删除 Origin/CSRF、关闭鉴权或绕过该机制。演示当日实时观看继续使用已支持的 SSH 隧道；静态回放站无需隧道。若要真正提供 Live 自定义域名，需另轮审查明确的代理信任边界和反 CSRF 测试后再实施。

未来经审查的命名 tunnel 可由操作者用本地配置文件运行，例如 `cloudflared tunnel --config /private/tunnel.yml run DEMO_TUNNEL_NAME`，不把敏感配置写入仓库。结束演示后停止该前台进程（或仅其自有进程），在后台关闭该 tunnel 的 public hostname/路由及 Access application，会话按其策略撤销；核对域名已不能访问。不要遗留公开 Quick Tunnel。此处均为文档，未创建 tunnel、修改 DNS、Access、服务或防火墙。

参考：[命名 tunnel 配置](https://developers.cloudflare.com/tunnel/features/locally-managed-tunnels/configuration-file/)、[Access 策略](https://developers.cloudflare.com/cloudflare-one/access-controls/policies/)、[邮件一次性验证码](https://developers.cloudflare.com/cloudflare-one/integrations/identity-providers/one-time-pin/)。
