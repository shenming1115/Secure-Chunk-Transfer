# 一对多演示部署工具（待人工审查）

本目录提供独立演示工具：一个 DC 上的 Sender、NATS、Coordinator 和 Agents，将同一文件分发给本地 r1 及远程 r2/r3。交付检查包括离线测试与显式开启的 Windows 本机 PING 替身测试；结果以交付回执为准。没有配置服务器、连接 SSH、读取真实私钥、启动真实角色服务或部署。下面的命令供审查通过后由操作者执行，不代表已完成跨主机验证。

所有操作必须在拥有本机地址 `192.0.2.10` 的 Linux DC 上发起。r1 使用本地 helper，不通过 SSH；r2/r3 使用其各自 OpenSSH。r1 的 `receiver_listen`、`public_url` 和 Sender/NATS 都使用 loopback。每个 Receiver 有独立输出、ledger、密钥和日志目录。工具不会修改 Go、调度器、权重、阈值、QoS 或冻结实验配置，也不会安装软件、修改防火墙或建立公网转发。

## 1. 人工准备 Windows OpenSSH 与专用目录

本轮拓扑固定 r2 为 Linux、r3 为 Windows，必须填写真实 OS。模板中的 `192.0.2.20`、`192.0.2.30` 是文档占位地址，`FILL_ME` 也必须替换。Windows 操作者先参照微软的 [OpenSSH 安装说明](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse)、[密钥认证说明](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_keymanagement) 和 [服务器配置说明](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration) 人工安装、启动并验证 OpenSSH Server。演示工具不做这些设置。

在 Windows 主机的管理员 PowerShell 中，由操作者先查看组件状态；仅在未安装时人工安装，然后启用服务。安装可能依赖 Windows Update 或已配置的组件源：

```powershell
Get-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0'
# 仅在 State 不是 Installed 时，由操作者执行：
Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0'
Start-Service sshd
Set-Service -Name sshd -StartupType Automatic
Get-Service -Name sshd
```

建议使用专用的**非管理员**本地账户 `capdemo`，不要加入 Administrators，也不要为演示放宽 WMI 权限或创建计划任务。由管理员人工检查并编辑 sshd_config，按实际配置放置以下专用匹配块，确认其后其他 Match 块的范围；工具不会改 SSH 配置：

```text
Match User capdemo
    AuthorizedKeysFile __PROGRAMDATA__/ssh/capdemo_authorized_keys
```

专用 SSH **公钥**由管理员加入 `C:\ProgramData\ssh\capdemo_authorized_keys`。这个授权文件不是 Receiver 私钥；其 ACL 只给 SYSTEM 和 Administrators，非管理员账户不需要读写该文件。下面使用 SID 避免本地化组名问题：

```powershell
# 仅在远程 Windows 的管理员 PowerShell 中人工执行。
$Authorized = 'C:\ProgramData\ssh\capdemo_authorized_keys'
icacls $Authorized /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F'
```

先查看并处理该文件原有的额外显式 ACL，保证最终只有上述两个主体；工具不替操作者修复 ACL。Windows 演示 `workdir` 必须事先存在、为绝对规范路径，ACL 仅当前演示账户与 SYSTEM 有访问权。目录不能是 junction/reparse point；SSH 账户必须能以同一身份启动和停止自己的 Receiver。Linux 演示目录必须事先存在、归当前执行账户所有、模式 `0700`，路径不能经过符号链接。`check` 是只读检查，不会创建目录或修权限。

专用目录先由管理员建立，清除旧 ACL 和继承，仅授予 `capdemo` 与 SYSTEM FullControl。管理员不把真实密钥放入本地工具包；以下只是人工目录准备步骤：

```powershell
$Work = 'C:\CapstoneDemo\receivers\r3'
if (Test-Path -LiteralPath $Work) { throw 'Choose a fresh demo directory' }
[void](New-Item -ItemType Directory -Path $Work -ErrorAction Stop)
$CapdemoSid = [Security.Principal.NTAccount]::new("$env:COMPUTERNAME\capdemo").Translate([Security.Principal.SecurityIdentifier])
$Acl = [Security.AccessControl.DirectorySecurity]::new()
$Acl.SetOwner([Security.Principal.WindowsIdentity]::GetCurrent().User)
$Acl.SetAccessRuleProtection($true, $false)
$Inherit = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor `
           [Security.AccessControl.InheritanceFlags]::ObjectInherit
foreach ($Sid in @($CapdemoSid, [Security.Principal.SecurityIdentifier]::new('S-1-5-18'))) {
  $Rule = [Security.AccessControl.FileSystemAccessRule]::new($Sid, 'FullControl', `
    $Inherit, 'None', 'Allow')
  [void]$Acl.AddAccessRule($Rule)
}
(Get-Item -LiteralPath $Work -Force).SetAccessControl($Acl)
```

然后由 `capdemo` 自己执行下列命令接管所有权并核对；如果失败，停止人工排查，工具不自动修复 owner 或提升权限：

```powershell
$Work = 'C:\CapstoneDemo\receivers\r3'
icacls $Work /setowner capdemo
if ($LASTEXITCODE -ne 0) { throw 'workdir owner change failed' }
$CurrentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$OwnerSid = (Get-Acl -LiteralPath $Work).GetOwner([Security.Principal.SecurityIdentifier]).Value
if ($OwnerSid -ne $CurrentSid) { throw 'workdir must belong to this deployment account' }
Get-Acl -LiteralPath $Work | Format-List Owner,AccessToString
```

Linux 操作者在自己的账户目录里人工建立私有演示目录，并同步 hosts.json 中的绝对路径；例如 `mkdir -m 700 /home/demo/capstone-demo/r2`（父目录应由操作者事先建立），随后 `chmod 700` 并检查 owner，不能让工具修复权限。

Linux 远端还需 Python 3.9 或以上、`nohup`、`sha256sum`，并支持 Python 的 `os.pidfd_open` 与 `signal.pidfd_send_signal`。只读预检会检查当前进程的 pidfd 能力；不满足就拒绝部署，保证后续 stop 能安全绑定原进程。DC 的主 CLI 需 Python 3.11 或以上。工具不自动安装依赖。

在 r2/r3 上人工限制入站来源为 DC `192.0.2.10`。SSH 安装产生的默认规则可能允许更广来源，必须人工收紧；只新增一条窄规则不能抵消已有宽规则。Windows 示例（先确认规则名与端口正确）：

```powershell
# 人工修改演示 Receiver 所在 Windows 的规则；不是工具自动操作。
Set-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -LocalPort 40930 -RemoteAddress '192.0.2.10'
New-NetFirewallRule -Name 'CapstoneDemo-Receiver-DCOnly' `
  -DisplayName 'Capstone demo Receiver from DC only' -Direction Inbound `
  -Action Allow -Protocol TCP -LocalPort 9101 -RemoteAddress '192.0.2.10'
```

若采用不同 SSH/Receiver 端口，应同步手工规则与 hosts.json。Linux 远程主机也由操作者从主机控制台人工采用同样的来源限制。先审计现有规则，确认当前管理通道不会中断，再处理允许更广来源的规则；窄 allow 不会覆盖旧宽 allow。Ubuntu/UFW 示例：

```bash
# 在 r2 控制台人工检查，不由 demo.py 执行；按真实端口修改。
sudo ufw status numbered
sudo ufw allow from 192.0.2.10 to any port 40929 proto tcp
sudo ufw allow from 192.0.2.10 to any port 9101 proto tcp
# 根据上面的真实编号人工删除对应的旧宽规则，并再次审计。
# sudo ufw delete <confirmed-broad-rule-number>
sudo ufw status numbered
```

RHEL/firewalld 操作者先确认实际活动 zone，再人工建立来源 rich rules，处理原来宽开放的 ssh service/Receiver port；下例的 `public` 仅为占位 zone，必须替换为实际 zone：

```bash
sudo firewall-cmd --get-active-zones
sudo firewall-cmd --zone=public --list-all
sudo firewall-cmd --permanent --zone=public --add-rich-rule='rule family="ipv4" source address="192.0.2.10/32" port port="40929" protocol="tcp" accept'
sudo firewall-cmd --permanent --zone=public --add-rich-rule='rule family="ipv4" source address="192.0.2.10/32" port port="9101" protocol="tcp" accept'
# 经控制台确认后，手工移除相应 zone 中现有的宽 ssh/service/port 放行。
sudo firewall-cmd --reload
sudo firewall-cmd --zone=public --list-all
```

防火墙规则中的 DC 地址必须与 hosts.json 的 r1.ssh_host 一致；工具从 hosts 读取地址，不以此 README 示例硬编码。SG 与生产 AS64500 环境排除在演示操作范围外；本工具也不声称进行了 ASN 所属关系验证。不要开放 Sender 或 NATS 的公网监听。Windows OpenSSH 需要能够启动 PowerShell；远程 helper 会检查进程路径、启动时间和记录的 PID，再操作自己拥有的进程。

## 2. 专用 SSH 公钥、ssh-agent 与固定 known_hosts

部署前还需要操作者人工处理两项环境前提。审查方在真实 DC/r2/r3 路径发现 MTU 黑洞：DF ping 1414 能通、1422 失败，大流量传输会停滞。应先核对真实目标地址、DC 源地址及出接口，再由操作者在 DC 为 r2/r3 分别设置主机路由，例如：

```bash
# 仅由操作者在 DC 手动执行；用 hosts.json 的实际地址和真实接口替换占位符。
sudo ip route replace <receiver-ip>/32 dev eth0 src <dc-ip> mtu lock 1400 advmss 1360
```

这是该环境的审查方实测与人工处理方式，工具不会探测或修改路由/MTU，不会操作 SG。不要把这些占位符直接交给 shell，也不要对其他主机建立示例路由。

审查方确认 Windows 11 客户端 r3 的默认执行策略为 Restricted。部署账户应在自己的 PowerShell 会话中人工设置 CurrentUser 的 RemoteSigned，随后再次核对实际策略；工具不会执行或修改任何执行策略：

```powershell
# 由 capdemo 本人手动执行，作用域仅 CurrentUser。
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
Get-ExecutionPolicy -List
```

若组织策略仍阻止脚本执行，停止人工排查；不要通过管理员组、机器级 Bypass、WMI 权限或计划任务替代本工具的权限要求。

操作者在自己的工作站或 DC 人工生成带口令的专用 SSH 密钥，私钥留在操作者控制的 SSH agent 中。工具只接受 `.pub` 公钥文件作为 `--identity-public`；不接受私钥路径，不读取、上传或保管 SSH 私钥。不要把口令放入命令、环境变量或 hosts.json。Linux 的人工准备示例：

```bash
ssh-keygen -t ed25519 -f "$HOME/.ssh/capstone_demo"
# 在提示中设置非空口令，然后仅由操作者加入已启动的 agent。
ssh-add "$HOME/.ssh/capstone_demo"
```

如果密钥在 Windows 上，按微软密钥认证文档人工启用 ssh-agent 并用 `ssh-add` 添加；必须确认 DC 发起连接时拥有所选公钥对应的 agent 身份。工具使用显式公钥 `IdentityFile`、`IdentitiesOnly=yes`、批处理认证及固定 known_hosts，拒绝交互式密码回退。

必须通过主机控制台或可信独立渠道取得 r2/r3 的 SSH host-key 指纹，再与本地候选记录逐项核对。`ssh-keyscan` 只收集网络给出的密钥，不能认证主机身份。确认之后，人工建立专用、固定的 known_hosts 文件，权限 `0600`，并使用该文件的绝对路径。非默认 SSH 端口应采用 `[host]:port` 条目。工具不调用 keyscan、不自动接受新 host key、不修改 known_hosts。

## 3. 构建及 hosts.json

构建和 DC 工具需要本地 Bash、Git、Python 3.11 或以上、满足 go.mod 的 Go，以及已经缓存的模块。Linux 远程 r2 也必须预装 Python 3、sha256sum 和 nohup，支持 pidfd 的 Linux/Python 才能安全启动和停止；Windows r3 需要原生 PowerShell 和 OpenSSH。build.sh 强制 `GOTOOLCHAIN=local`、`GOPROXY=off`、`GOSUMDB=off`、`GOWORK=off` 和 `-mod=readonly`；依赖缺失就失败，不下载工具链或依赖。只接受 `feature/demo-deploy` 分支，拒绝 dirty 的已跟踪 Go/go.mod/go.sum；新增演示工具可以尚未提交。Agent 不需要也不会使用 `-secret-file`，它按原有任务路径工作；SecretFile 仅由需要 HMAC 的 Sender/Receiver/Coordinator 使用。

```bash
# 仅编译和写本地包，不部署、不启动服务器。
bash deploy/demo/build.sh
```

生成 `deploy/demo/dist/linux/` 与 `dist/windows/` 中的 sender、receiver、agent、coordinator、receiver-keygen、agent-keygen、transferctl（Windows 为 .exe）。两平台均为 amd64、CGO_ENABLED=0、-trimpath；build-info.txt 记录当前 commit、分支、Go 版本、平台和构建选项。SHA256SUMS 按相对路径排序，覆盖十四个二进制及 build-info.txt。dist 已存在时拒绝覆盖；失败保留 `.dist-build.*` 以供核对。构建时间作为元数据记录，因此不同时间生成的整包 SHA 不保证相同。

将 hosts.example.json 复制为本地 `hosts.json`，填写 r2/r3 的地址、用户名、OS、公网可达的 Receiver URL 和专用目录。所有 `workdir` 必须预先创建为私有目录；每台主机使用专用目录，不与任何采集、旧实验或产品目录共用。hosts.json 只含公开连接参数，不得包含口令、私钥或秘密。模板 r1 的 `/opt/capstone-demo/r1` 需要由操作者预先建立并交给执行账户；也可在模板副本里改为该账户自己的绝对专用目录。

操作者必须事先提供 DC 专用工作目录内的可执行 `nats-server`。工具不下载或安装 NATS；其 SHA 会写入证据，版本由操作者另行记录。不要给出其他环境正在使用的二进制或数据目录。

## 4. 人工运行顺序

以下示例从 `deploy/demo` 运行；用真实绝对路径替换值。所有子命令都使用相同的 hosts、known-hosts、公钥和 dist。先检查帮助与参数，再逐步执行，每步失败时保留证据并停止。

```bash
COMMON=(--hosts /home/demo/hosts.json \
  --known-hosts /home/demo/known_hosts.demo \
  --identity-public /home/demo/.ssh/capstone_demo.pub \
  --dist /home/demo/demo-deploy/deploy/demo/dist)

python3 demo.py "${COMMON[@]}" check
python3 demo.py "${COMMON[@]}" push
python3 demo.py "${COMMON[@]}" keygen
python3 demo.py "${COMMON[@]}" prepare --sender-port 29000
# 或 prepare --source /home/demo/input/source.bin --sender-port 29000
python3 demo.py "${COMMON[@]}" start-receivers
python3 demo.py "${COMMON[@]}" run \
  --nats-server /opt/capstone-demo/r1/nats-server --nats-port 24222
python3 demo.py "${COMMON[@]}" verify
python3 demo.py "${COMMON[@]}" stop
python3 demo.py "${COMMON[@]}" collect
```

`push` 传入与 OS 对应的 dist 二进制及 remote_linux.py/remote_windows.ps1，并逐项核对 SHA；`keygen` 在角色主机的专用目录生成 Receiver 私钥，仅拉取公开 keyring。数据密钥和私钥不进入证据包。当前 prepare 使用公开演示 HMAC 值 `dev-secret`，标为 public demo value，并通过文件路径传给角色；这是公开演示配置，不能用于生产秘密。`prepare` 创建默认 64 MiB 全零公开夹具，或复制 `--source` 指定文件，生成 manifest.json 并启动 Sender；Sender 必须一直存活到 `run` 结束。流程会确认 manifest 已创建，再启动对应 Receiver。不得复用一份已完成会话的目录或把旧证据覆盖掉。

默认 `run` 为正常分发，启动 a1–a4 四个 Agent。可另建独立演示目录做故障隔离，例如 `run ... --kill-receiver r3 --after-chunks 3`；或加 `--malicious-agent` 让 a4 篡改所有上传分块。`--after-chunks` 必须与 `--kill-receiver r3` 同时使用，并小于 manifest 总块数；`--timeout` 默认为 600 秒。故障场景与正常场景分开留证；被杀或最终验证失败的 lane 仍标为 **FAIL**。即使其他 lane 成功且符合演示的预期故障条件，也不能把失败 lane 改记 PASS。场景预期结果单独记录。

Coordinator 会创建 JetStream 的 SECURE_TRANSFER；Agent 等待 stream 有界限。工具只使用这次会话自己的 NATS 数据目录与角色 PID，不重启或清理其他服务。`stop` 依据记录的进程身份只停止本次工具启动的进程，不按名称扫杀、不删除工作目录，不改防火墙。

## 5. 验证与证据

verify 核对每条 lane 的终态及接收文件 SHA-256 与源文件 SHA-256，记录 Coordinator 退出码并保留其原有签名状态/BLAKE3 校验日志；SHA-256 与 manifest 的 BLAKE3 是不同算法，不相互直接比较。DC 保留 prepare-receipt.json、run-receipt.json、demo-report.json、角色 stdout/stderr、输出 SHA、per-lane 汇总和构建身份。先 stop 再 collect，避免把实时变化的 ledger/日志当成一致快照。collect 只获取规定的 Receiver 日志和 output.bin.ledger.json，不下载 key/private/secret 文件或任意目录。任何证据缺失、截断或解析失败应明确标为未知或失败。

缓存日志 `chunk_cache hits=... misses=... cached_bytes=...` 是每个 Agent 的累计快照。并发 workers 可能让旧快照晚于新快照打印，因此按每个 Agent 观察到的最大累计 hits+misses 快照汇总，再相加；不是按日志最后一条，也不是每 lane 的独立计数。per-lane elapsed_seconds 使用 events.jsonl 中 multi_receiver_session 起点至该 lane 的 terminal event；它不包含准备和收尾。缺少起点/终点、缓存关闭或日志不足时写 `null`/unknown 并说明原因，不能用 lane assignment 数伪造 Sender fetch 次数。结束日志的正常条件是所有 lane verified，Coordinator exit 0 且 MULTI_RECEIVER_FINAL_OK；失败隔离场景仍保留具体 FAIL lane。

交付包包含本目录的受审源码、模板、说明和离线检查结果；本地构建成功后还包含 dist 内十二个二进制、build-info.txt 和 SHA256SUMS。静态检查命令为 `python3 deploy/demo/check_static.py`，只检查本地 Git 元数据和源码；离线测试命令是 `python3 -m unittest discover -s deploy/demo -p 'test_*.py'`。离线测试不连接 SSH、不调用角色二进制、不启动 NATS。操作者后续在 Linux/Windows 的原生启动、SSH、ACL、跨主机数据传输、故障与收尾检查必须另外执行并记录，不能把本轮静态结果写成部署验证通过。

上一轮首次成功的本机离线检查为 **93/93 PASS，0 skipped**，随后最终为 96/96；静态初验为 18/18 PASS。最初运行遇到测试临时目录的 sandbox 权限问题，随后把 TMP/TEMP 指向已授权证据目录；没有修改产品逻辑或测试断言。完整文本扫描随后补齐无扩展名及 `.cjs` 等文件。fix1 的最新统计以本轮交付回执为准。检查器扫描 Git 跟踪文件及新演示源码的所有有界普通文本，不依赖扩展名；私密文件名只检查元数据并阻断，不读取其内容。二进制或生成包的排除逐项标明原因，不把它们写成已经做过文本扫描。

运行证据包应从 collect 指定的证据目录另行制作，附完整文件清单和 SHA256SUMS；不要从整个 workdir 直接压缩。hosts.json、known_hosts、SSH 身份文件及所有私钥/秘密不属于公开证据包。生成 ZIP 后核对每个条目与清单，另给 ZIP 的完整 SHA-256，并保留失败场景证据。

## 6. Windows fix1：审查方实测与本轮验证范围

上一轮 ZIP SHA-256 为 `52895bdb0f4d2da25a35b06e3dff375c45ce7dfcbc9a34b18b1f4d6946ffddb7`，已通过代码审查。审查方在 Linux 重跑离线测试得到 94 PASS、2 个 Windows 专用测试 SKIP，并在 LF 检出下确认 gofmt 为空；这些是审查方的结果，不是本轮执行。原 Windows 检出的 301 个基线 CRLF 格式差异仍保留历史记录，本轮不改 Go 字节或 dist。

审查方在 r3（Windows 11 IoT Enterprise LTSC 2024 build 26100、OpenSSH_for_Windows_9.5、非管理员 capdemo）确认三项事实：SSH 会话进程受 job object 管理，普通子进程会随会话结束被杀；job 允许 CREATE_BREAKAWAY_FROM_JOB，按此标志原生创建的进程能存活；网络登录身份的 WMI/CIM 查询被拒绝。工具不通过管理员组、WMI 权限修改、计划任务或系统服务来绕过这些约束。

fix1 的 Windows 启动设计使用 CreateProcessW，加上 breakaway、无窗口及 STARTUPINFOEX 标志。lpApplicationName 为已核验的绝对 exe，命令行包含经原 CRT 引号函数处理的 exe 与每个参数。stdout/stderr 日志只以 CreateNew 创建；标准句柄白名单严格限于 NUL 和两个日志句柄，不继承 SSH 管道。job 拒绝 breakaway 时明确失败，绝不回退。创建后持有原 hProcess；身份、ACL 或收据写入失败时只清理这个句柄指向的子进程。

审查方已补充批准 CreateFileW 为第 12 个 kernel32 API，解决 Windows PowerShell 5.1 的 FileStream 无法打开 NUL 的问题（见[微软参考源码](https://github.com/microsoft/referencesource/blob/main/mscorlib/system/io/filestream.cs#L820)）。仅允许固定 NUL 用 GENERIC_READ/OPEN_EXISTING；两个角色日志用 GENERIC_WRITE/CREATE_NEW/FILE_SHARE_READ，特殊标志仅 FILE_FLAG_OPEN_REPARSE_POINT。日志在 native 打开前后都经 Get-DemoChild 检查，没有 reparse/path/ACL 问题才启动；任一 CreateFileW 失败立即关闭此前句柄，不启动进程、不删除已创建日志。三个 SafeFileHandle 用 SECURITY_ATTRIBUTES.bInheritHandle=TRUE 创建；本实现同时保留 SetHandleInformation 显式确认继承标志，因此 P/Invoke 共 12 个，并始终使用精确三句柄白名单。CreateProcessW 返回后先保存错误码，再立即关闭父副本，避免关闭操作掩盖 breakaway 拒绝错误。

Windows 身份收据使用 pid、GetProcessTimes 返回的 int64 creation_filetime、QueryFullProcessImageNameW 返回的 exe；ISO 时间只作展示，不记录命令行。status/stop 不用 WMI，只有 OpenProcess 错误 87 表示进程不存在，其他访问错误必须报告。stop 在同一个最小权限句柄上再次核对 creation_filetime 与 exe，一致才终止并最多等待 10 秒；不接受调用方 PID，不按名称搜索。旧格式收据不能混用，修订后应使用新的专用演示目录。

只读 Windows 检查先确认 Win32NT，再从注册表 ProductName 确认包含 Windows；实际 Windows 11 可能显示 Windows 10 产品名，不按这段文字误判版本。端口检查用 .NET GetActiveTcpListeners，按端口号同时检查 IPv4/IPv6。模板 Receiver 端口统一为 9101，r2/r3 SSH 示例分别为 40929/40930，r3 ssh_user 为 capdemo；真实地址仍由用户填写 hosts.json。

Windows 本机集成测试采用单独 job 和复制的 PING.EXE 替身，模拟 helper stdin/stdout 管道；只操作测试临时目录和本轮创建的进程，不连接 r2/r3，不 SSH、不读取真实密钥。默认 unittest discovery 只跑纯离线用例，不启动 helper 或 PING；单独运行 `python3 deploy/demo/test_windows_integration.py --execute --evidence-dir <新的本机绝对目录>` 才执行七项 native 测试（fix1五项加fix2两项）。不覆盖已有证据目录。原始 stdout/stderr、实际账户 SID、管理员组是否在令牌中及管理员令牌是否启用均记录，避免把未提权管理员账户写成普通账户。实际测试结果及失败以本轮回执为准，不能据此宣称真实部署通过。

## 7. Windows fix2：重复 ACL 与失败证据

fix1 ZIP `ed06df96c9742602003fb3d7aafca3b6b403c54cdc3cbdca90c917ee2d1ee97b` 已通过审查；审查方在真实三机的 check/push 均通过，Windows keygen 阶段发现同一对象第二次 ACL 写入需要 SeSecurityPrivilege。这些仅记为审查方实测，不冒充本轮执行。

Set-PrivateAcl 现在为每次调用建立新的 FileSecurity/DirectorySecurity 描述符，只设置 owner 与 protected DACL，通过文件对象 SetAccessControl 写入，不读取或写入 SACL，不使用 ACL 写入 cmdlet 或后续 icacls。实际写入前保持路径和 reparse 检查，最终由 Assert-PrivateAcl 只读核对当前账户/SYSTEM。本机第6项对同一个文件、目录连续设置两次；第7项用公开 dummy keygen 替身验证 verify→verify→keygen，检查并删除本次替身生成的两个占位输出。不会使用真实私钥或重建 dist；完整结果以本轮交付回执为准。

SSH 返回非零时，helper stdout 的失败 JSON 仍会被解析，并报告 host、op、error、reason；没有失败 JSON 时，错误保留去掉 CLIXML 进度包装后的 stderr 末2000字符和 stdout 末2000字符，不附加请求或 argv。CLIXML 中的真实 error/warning 文本保留，破损 envelope 明确标注。read_only 和 bootstrap_hashes 使用同样的响应处理，成功的 bootstrap 哈希字典保持原语义。Windows helper、只读与 bootstrap 脚本抑制 progress，PowerShell 调用保留 NonInteractive。工具不假定远程 exit20会穿过 -Command/SSH原样传回；任何非零都按实际响应处理。

## 8. demo fix3：现场兼容补丁与故障时序证据

审查方在三台真实主机部署fix2并完成正常场景3/3，属于审查方实测。公钥记录现在允许唯一的可选字段revoked_at，且必须精确等于Go零时间 `0001-01-01T00:00:00Z`；非零时间、其他表示形式或任何额外字段（包括private_key）仍拒绝。既有身份、状态、公钥字节、有效期和数量校验保留。

演示Receiver显式设置 `-max-concurrent-writes`，取演示Agent数量乘每Agent worker数量。默认4×2=8，与Agent实际启动的worker参数共用同一组常量，避免默认Receiver并发4导致请求体尚未读取就被拒绝。此变更只涉及演示工具启动参数，不改Go、信任权重或调度算法；并发提高可能增加Receiver写盘和锁竞争，故障隔离问题仍需单独审查。

run-receipt.json增加fault对象：stop_issued_utc是DC在调用停止操作前的时间（包含remote安全预检开销），stop_completed_utc是停止回执返回后的时间，stop_state保留回执原状态；completed_chunks及snapshot_utc是停止前最后一次/status响应的计数与DC收到该快照的时间。它不是停止完成时的精确计数，也不伪造停止后的/status快照。lane_ended_utc来自DC Coordinator的严格session对应终态事件；缺失、重复、损坏或未知lane会记录证据错误，缺失时间用null。

若目标lane的终态时间早于或等于停止完成时间，fault_effective=false，原因lane_ended_before_stop_completed；已经退出或未启动也记false。终态证据缺失或损坏时为null/未知。只有确实收到stopped回执且目标lane随后结束，才可分类为fault_isolation；这个时序判据不证明全部网络请求都被立即取消。无效/未知故障不会报为故障场景，run先写回执再报错；各lane的PASS/FAIL仍按实际输出和终态独立计算，不把故障预期变成PASS。

本轮调查只用本机loopback假Receiver与机制模型，记录4×2 worker、3条lane、128分块的占用和派发延迟；模型没有执行完整Go/NATS/加密数据路径。源码证据、原始时序、锁和ledger调查、已证实与推测边界、尚未实现的方案见本轮中文调查报告。工具改动没有修复Go中的lane隔离、取消、探测、store锁或持久化策略；这些留待审查。


## 9. demo fix4：multi-receiver 最小 Go 隔离修复

fix3 ZIP `171f1b9118f3aa9f47a3f10ab045cf97ab87141a2fc28972006bbbee94db2225` 已审查通过。前述 fix1–fix3 的“不改 Go／不重建 dist”是各历史轮次的范围；本轮单独授权只在 `feature/demo-deploy` 做本地 Go commit，并由 `build.sh` 从该 commit 重新编译 dist，`build-info.txt` 必须记录新的 commit。不 push、不设 upstream、不打 tag、不改历史；`deploy/demo/` 演示文件继续未跟踪，不进入这些 Go commit。没有 SSH、部署、服务器或真实密钥操作。

F1 在 multi-receiver 路径始终异步探测：每 lane 一个限频探测 goroutine，结果回到主循环，失败结果只请求尽快探测，不阻塞结果处理；发布前再检查 lane 的暂停／失败状态。原 5 秒状态客户端超时、30 秒不可达门槛及探测间隔不变。F2 的 `-max-in-flight-per-lane` 默认 0，仍不限制；F3 的 `-upload-dial-timeout`、`-upload-response-header-timeout`、`-upload-timeout` 默认都为 0，保留原 HTTP client／transport／超时和默认 stream 收尾。Sender 下载 client 与 TLS 输入不变，新预算只用于 Receiver 上传；显式预算耗尽时会取消该次失败 stream 的来源读取，以释放请求体 writer。F1 不用于一对一；默认 F2/F3 不改变一对一行为。既有测试和最终回归结果见交付回执。

demo 显式设置每 lane 上限 3，以及上传连接 3 秒、响应头 10 秒、总预算 20 秒。连接预算作用于 TCP 建连，响应头预算从完整写出请求后开始，总预算还覆盖请求体写入卡住和响应体读取。这些有限预算可能令慢但可工作的上传失败，不保证所有网络和磁盘环境都能成功。

F2 限制的是 Coordinator 当前活跃 assignment 的数量。既有 lease 为 5 秒，短于 20 秒上传预算：lease 到期后原上传仍可能执行，因此该上限不能当作 Receiver 的物理 HTTP 请求并发上限。本轮没有在途取消协议，不取消已经派发或排入 Agent 队列的任务；Receiver store 锁、ledger 整体重写及 fsync 策略保持原状。Dual-Trust 权重、阈值、公式及 Failed 证据分类不变，不增加中性证据，也不滤除 Failed。

最终本机全量 Go 测试使用三条 lane、4 个 Agent × 2 个 worker、128 个 1 MiB 分块，r3 接受 TCP 后不读取、不响应。固定组 r1/r2 verified、SHA-256 与源文件一致，r3 failed，原因为 receiver_unreachable。冻结 `03ba3a7` 控制组也保住了健康 lane，所以现场“健康 lane 一起失败”没有在本机构造场景复现，不能把本轮结果说成已证明现场根因或总体耗时改善。没有操作防火墙模拟内核静默丢包；接受连接的应用层黑洞也不能替代真实跨系统网络和 MTU 验证。

最终固定组的诚实 a1/a2/a3：正常及故障最终 O 均为 1，最低观测值也为 1；诚实 a4 的 O 从正常最终 1 降至故障最终及最低观测 `0.666666667`，下降 `0.333333333`。其两次 lease timeout 各保留 severity=1/6 的原 operational 证据。诚实上传仍可能受这类误罚，本轮没有改变证据语义。阶段专项的 a1 最终 O=0.88 仅保留作初步记录，不替代最终全量数据。

本轮 `go build ./...`、`go vet ./...`、`go test ./...` 已实跑通过。离线检查、静态断言、修改文件 LF 规范化后的 gofmt，以及 `-race` 的最终计数和版本身份，以本轮最终回执及原始输出为准；早期失败与后续修正完整保留，不能据历史轮次结果替代本轮验证。新增 dist 的 SHA256SUMS 和 build-info 随本轮候选包交付。候选完成后停止等待审查，不自动部署；仍需后续真实三机验证，尚未实施的修复不得混入本轮。


本轮完整 `go test -race -json -count=1 ./cmd/coordinator` **未通过**：首次出现约23分52秒输出断层后触发默认测试超时，原因未确证；相同源码和命令重跑时，全健康会话的 r3 末块三次耗时约6.97/7.35/7.95秒，超过原5秒租约，账本形成127 completed＋1 failed，Receiver实际文件完整且最终校验成功，随后触发Coordinator终态不变量错误。冻结03版与本轮保留了同一终态赋值公式；不能将该结果归为数据竞争已修复或race通过。未修改lease、attempts、scheduler或证据规则来绕过失败。

其余竞争用例的补充运行明确排除上述大型集成用例，得到37 PASS；它只证明该子集，没有替代两次完整race失败。候选包保留完整失败日志、迟到结果、双方账本和文件SHA。本轮可以审查源码及正常Go回归结果，但不得标为全部验收通过或据此开始fix5；fix5须继续等fix4审查通过。


## 10. demo fix4b：Receiver ledger 完成预算与 lane 收尾

本轮保留 fix4 的 F1/F2/F3。审查方提供的现场 events 分析显示，健康 lane 在 r3 被停止前就已返回 Receiver 签名的 write_failed；128 块两条健康 lane 都停在84，512块都停在187。本轮未读取DC现场文件或连接真实主机，这些现场事实来自审查方。新的本机 v3 key-envelope＋merkle-root 测试用于验证该根因，不能再把此前 legacy manifest 的对照结果当作现场 v3 配置已覆盖。

旧 ledger 上限为 `2 × len(MarshalIndent(manifest)) + 65536`。root-only manifest 省略完整分块摘要/认证路径，而 completed ledger 保存三个摘要、Merkle proof、AEAD/重放 nonce 和更深缩进，旧上限不足。R1 按每个 session 取 `max(旧上限, 完整完成形态估计)` 后累加：深度为 `ceil(log2(全部分块或分片数))`，v3/v4 两种验证模式都计 proof（真实Sender的full-list也附带它）；使用实际Chunk的JSON字段形态、map索引键、实际nonce JSON转义和第二份nonce列表，计入v4的分片/group字段。session头部、时间、history、staging basename及每session65536个编码后错误文本字节另有余量；所有加乘做溢出检查，总metadata不能超过MaxInt64/3。

ledger版本、恢复路径、序列化与fsync策略不变。新旧读取都使用同一maxLedgerBytes，且新值不小于旧值。原 `planned += 3*metadata` 和 ValidateManifests 随新估算增加预留，默认temporary仍是2147483648字节，没有提高。规范元数据之外的额外请求proof/超长错误仍受实际写入长度护栏约束，本轮没有改变其输入协议或证据分类。

| 1 GiB明文、1 MiB块/片的预算计算 | replicated，1024块 | erasure 4+2，1536片 |
|---|---:|---:|
| ledger上限（常用字段长度的metadata形态） | 2406600 | 4323540 |
| 三份metadata预留 | 7219800 | 12970620 |
| staging/shard/scratch基础字节 | 1073741824 | 2685403136 |
| 一个上传stream（含tag和探测字节） | 1048593 | 1048593 |
| 总需要 | 1082010217 | 2699422349 |
| 默认2GiB预留是否允许 | 是 | 否 |

这些是空间推导，不创建1GiB实体payload或声称所有分块大小均能通过；块数越多、proof越深，metadata预算越大。4+2的基础payload/shard预留在R1之前就已经超过2GiB，仍需由操作者另行评估资源配置；工具不自动放宽限额。

R2 把 multi-receiver finalizeLane 的两处终态不变量 fatal 改为该lane failed/runtime_invariant_failed，记录原Final标记、完整错误、发生阶段与计数，再由主循环持久化失败状态并继续其他lane。最后一块三次都在5秒lease后送达有效回执的确定性测试仍要求三次拒绝、127 completed＋1 failed，绝不追认迟到结果；其他lane照常verified。一对一路径与internal/scheduler未改。

R3 仅将两个大型墙钟集成文件置于 `//go:build !race`。race插桩使真实文件校验和持久化变慢，不能用它在原5秒lease下比较吞吐；大型legacy与新v3矩阵仍在普通go test中完整执行。确定性不变量/迟到回执测试和其余coordinator、receiver、agent测试仍在race构建运行；最终race命令没有skip用例参数。20分钟是整个测试进程的退出上限，给512块durability/serialization单元测试留量，不修改5秒lease、20秒上传预算或90秒fixed黑洞场景断言。

R4 以真实NATS JetStream、4 Agent×2worker、三Receiver运行v3 envelope与merkle-root；每个Receiver使用本次测试内存生成的X25519私钥，只输出public manifest/envelopes、日志、ledger、计数和哈希。修复前后各运行128块正常、F1/F2/F3开启黑洞、冻结源码关闭F1/F2/F3黑洞对照，并补512块正常；源码身份、唯一overlay/机械diff、实际阈值与全部结果见本轮交付回执。修复前的诊断命令退出0只表示观察完成，不能当旧产品通过；不完整、超时或真实失败一律按原结果保留。三项隔离开关关闭后的实际健康lane结果必须如实报告，不预设它会失败。

本轮不改变 Dual-Trust 计算、权重、阈值，不新增中性证据，不把存储失败说成Agent篡改。lease5秒与upload20秒的嵌套、全局max-in-flight、每块整体重写ledger并fsync、锁粒度与在途取消仍未修改。首次测试字段名错误、fixture时序错误及辅助控制副本准备失败均保留原始记录与修正；最终Go/full-race/静态/离线结果以本轮回执为准。

本地Go提交只追加在113d55bc之后的feature/demo-deploy，demo文件保持未跟踪；新dist由原build.sh从最终本地commit构建。没有SSH、push、上游设置、tag、历史改写、真实服务器/密钥或当前采集文件操作。交付后停止等待审查；fix5必须等fix4b审查通过再开始。

## 11. demo fix5：目标机本地准备与带外登记

fix4b 已经审查通过并由操作者部署到真实三机：正常 128 MiB 三条 lane 全部通过；杀 r3 时 r1/r2 verified、r3 receiver_unreachable 且 fault_effective=true；恶意 a4 三次 hash_mismatch 后被隔离、三条 lane 全部通过。现场确认的主根因是 Receiver ledger 预算的 84/187 块边界。这些属于审查方报告的真实环境结果，不是 fix5 执行结果。

本节是 fix5 的当前操作入口；前面各节保留各轮历史、底层命令与实测边界。fix5 以 `feature/demo-deploy` 的 `636a777dac196f7a9c9fdd065d8a37b7d6dd8f8d` 和 fix4b 包为基线，只新增/修改演示脚本、Python 与测试/文档，不修改 Go 或 dist，不做任何 commit、push、上游设置或部署。以下 bootstrap 是操作者**在目标机控制台本地运行**的独立管理脚本；`demo.py` 不远程改 SSH、账户、防火墙或系统服务。仅 DC 本地 bootstrap 管理本机演示 MTU 路由 unit。SG/BIRD/生产网络不参与。

### 11.1 开始前检查

- 使用带外控制台，并在阶段一到阶段二之间保留当前登录会话和原有登录方式。先 dry-run，确认目标、端口、账户和目录；不要在 Codex 工作机执行真实 prepare/lockdown。
- SSH 专用私钥仍由操作者的 ssh-agent 持有，必须带口令。所有配置只引用公钥文件；口令、私钥和秘密不写入参数、配置、登记码或日志。
- 核对 fix4b dist 的 SHA256SUMS 和 build-info，fix5 不重编译、不覆盖 dist。Receiver 密钥将在 **2026-11-16** 过期；演示前执行“**重新 push + keygen**”，用新的 scenario 专用目录完成它们，避免覆盖旧收据或私钥。keygen 的有效期仍需操作者查看公钥 JSON，不把日期说明当作续期动作。
- cp2 **当前仍以 root 运行**，本轮没有迁移。模板 r2 的 ssh_user=root 表示这一现状；已完成下文人工迁移后可改为 capdemo，schema 同时接受这两种 Linux SSH 账户。r3 的 capdemo 是非管理员；内置 Administrator 禁用不构成问题，脚本不按管理员账户名取身份。
- DC、目标机目录不能混用正式采集或旧实验路径。Linux 要求私有目录 0700 且 owner 为部署账户；Windows 要求 owner 为 capdemo、protected DACL 仅 capdemo 与 SYSTEM。所有路径禁止 symlink/junction/reparse point。

### 11.2 登记码的信任与幂等规则

目标机打印的人眼指纹和末行 `CAPDEMO1:...` 必须从控制台或其他可信带外渠道取得。登记码只含公开的 IP/端口、角色 id、OS、账户、工作目录与全部 host 公钥。它的外层是 `version=1`、base64 `payload` 和该原始 payload 的 SHA-256；内层含 `id`、`host`、`ssh_port`、`os`、`user`、`workdir`、`receiver_port`、`host_keys`。每个 host_keys 条目含规范的 public_key 公钥行与 SHA256 指纹。

这个 SHA 只能发现损坏，**不是签名或身份认证**；攻击者若能替换带外登记码，也能重算 SHA。信任来自带外拿到的原始公钥。enroll 对比网络扫描出示的公钥集合与登记码集合，必须逐条逐字节一致；扫描只是比较材料，不作为信任来源。缺失、额外、不同或重复公钥都拒绝。通过后使用固定 `known_hosts.demo` 的 `[ip]:port` 条目和严格 host-key 校验完成公钥登录，不降级、不交互密码回退。

bootstrap 重跑时，同一配置/账户/目录/规则应跳过；已有对象与请求不同或当前管理员无法安全读取既有私有目录状态时停止，保留证据，操作者先审查差异。不为核验而夺取原目录所有权或临时放宽 DACL。它不是任意旧服务器配置的自动修复器。阶段二必须由操作者在 enroll 的公钥实际登录和只读检查通过后回到目标机运行；登记码本身不能证明新通道已验证。

### 11.3 Linux 新机：prepare → enroll → lockdown

支持 Ubuntu 22.04/24.04、Debian 12/13。把 deploy/demo 的 bootstrap 目录及配套 enrollment.py 按原层级复制到目标机的本地临时管理目录（例如 /root/capdemo-bootstrap/host-bootstrap 与 /root/capdemo-bootstrap/enrollment.py），配置使用绝对路径的 JSON 文件（文件名可以为 bootstrap.conf）。值都从文件读取，不把 IP、端口、账户或公钥内容拆成命令行参数。Linux 模板为 host-bootstrap/bootstrap-linux.example.conf，严格字段是 id=r2、host、dc_ip、ssh_port、receiver_port、user、workdir、authorized_public_key_files、allow_root_public_key、enrollment_verified；后两个是布尔值。配置中的主机地址应为 DC 可达的实际 IPv4；Receiver 只允许 DC 来源。公钥文件只能是操作者确认过的 `.pub`，不能是 SSH 私钥或 Receiver keyring。

```bash
# 目标机控制台，先检查 JSON，再预演；以下路径替换为真实的本地绝对路径。
sudo bash /root/capdemo-bootstrap/host-bootstrap/bootstrap-linux.sh prepare --config /root/capdemo-bootstrap/bootstrap.conf --dry-run
sudo bash /root/capdemo-bootstrap/host-bootstrap/bootstrap-linux.sh prepare --config /root/capdemo-bootstrap/bootstrap.conf
```

prepare 新建非 root capdemo、授权公钥、独立工作目录和 sshd drop-in；保留原端口/登录方式，只增加演示通道与窄 Receiver 放行规则。Python 3.9+、pidfd、OpenSSH、UFW、systemd、nohup 和 sha256sum 必须先具备；依赖缺失时报告并停止，本版不自动安装。UFW 若尚未启用，prepare 先保留旧 SSH 的精确 allow，再增加新 SSH 与 DC-only Receiver allow 后才启用，不 reset 或修改默认策略。支持范围外的发行版/防火墙不做猜测。当前实现只支持普通 ssh.service 激活：若 ssh.socket active 或 enabled，预检在任何变更前停止。Ubuntu 24.04 的默认 socket 激活环境尚不满足本版新端口准备前提，不能声称全新默认镜像已经一键打通；须操作者在目标机控制台先人工切换到 service 激活、确认原有登录仍可用，再重新预检。没有一次性 VM 验证 socket 迁移，因此脚本不自动修改 socket unit 或猜测新端口已经开放。每次 SSH 配置变化先运行 sshd 配置校验，失败回滚、不重启。实际主机已有冲突的 drop-in、owner、账户设置或规则时必须先由操作者解决，不能用覆盖消除报错。

复制末行登记码到 DC 按 11.5 登记并取得成功回执后，由操作者核对成功公钥登录，将目标机配置的 enrollment_verified 从 false 改为 true（它只是人工确认，不是密码或凭据），再在目标机控制台运行：

```bash
sudo bash /root/capdemo-bootstrap/host-bootstrap/bootstrap-linux.sh lockdown --config /root/capdemo-bootstrap/bootstrap.conf --dry-run
sudo bash /root/capdemo-bootstrap/host-bootstrap/bootstrap-linux.sh lockdown --config /root/capdemo-bootstrap/bootstrap.conf
```

lockdown 关闭密码/键盘交互认证、按配置限制 root 公钥登录，列出拟移除的旧端口与宽泛 UFW 规则，须人工输入 YES 才删除。测试专用 --yes 不能用来跳过生产前审查。确认新公钥会话仍然可用后才关闭旧会话；再执行 demo.py check。不要把 prepare 的新增 allow 理解成已经删除所有原有宽泛规则。现有宽泛或无法识别、可能暴露 Receiver 的 UFW allow 会令 prepare 在变更前停止，交操作者审查；不静默保留这种暴露，也不自动删除。阶段一保留的旧 SSH allow 仍要在成功登记后的阶段二逐项核对关闭。

### 11.4 Windows 新机与已手工配置主机

以实际可用管理员账户在目标机控制台启动管理员 PowerShell；该账户名可以带空格，内置 Administrator 可以禁用。脚本使用 SID 处理 SYSTEM、Administrators 和 Users，不依赖本地化的组名。配置来自绝对路径 JSON 文件，不在参数里传密码或公钥正文。Windows 模板为 host-bootstrap/bootstrap-windows.example.conf，包含 version=1、id=r3、host、dc_ip、ssh_port、receiver_port、user、workdir 和 authorized_public_key_files；administrator_public_key_files、rdp_tunnel_only 与 enrollment_verified 是可选项；enrollment_verified 默认 false，只在操作者确认 DC 公钥实际登录成功后本地改成 true，才能执行真实 lockdown。缺失的工作目录父目录先列入预检计划，再按层级创建；新建祖先目录仅给 Administrators/SYSTEM FullControl，给 capdemo ReadAndExecute 以便遍历与只读路径检查，已有父目录 ACL 不修改。最终工作目录仍按先 owner 后 protected DACL 的顺序，仅保留 capdemo 与 SYSTEM。host_public_keys 仅供 dry-run 的公开测试夹具，真实 prepare/lockdown 禁止设置非空夹具。

```powershell
& 'C:\CapdemoBootstrap\host-bootstrap\bootstrap-windows.ps1' -Config 'C:\CapdemoBootstrap\bootstrap.conf' -Phase prepare -DryRun
& 'C:\CapdemoBootstrap\host-bootstrap\bootstrap-windows.ps1' -Config 'C:\CapdemoBootstrap\bootstrap.conf' -Phase prepare
```

新机可以安装 OpenSSH Server、创建非管理员 capdemo；随机初始密码只在本机内存中用于账户 API，不显示、不保存、不进入命令行。全新的默认 host-key 对全部缺失时，在目标机本地用固定默认路径的 ssh-keygen -A 生成；完整的已有 key 对跳过，不读私钥正文。部分缺失或自定义 HostKey 路径缺失时停止，不补造或替换现有身份。若 OpenSSH capability 安装提示 RestartNeeded，停止并要求操作者先重启再登记，不把未就绪环境写成成功。已有 capdemo 不重置密码。新授权文件只给 SYSTEM 与 Administrators，Match User capdemo 指向专用授权文件；可选管理员公钥使用 administrators_authorized_keys，不假定某个特定管理员账户存在。既有相同配置应跳过，有冲突则停止；不修改已有不同的授权文件、端口、ACL 或防火墙规则来强行通过。

专用工作目录按“先设置 capdemo owner、再关闭继承并收紧 DACL”的顺序处理，最终只允许 capdemo 与 SYSTEM。不要把顺序反过来，也不借助 WMI/CIM、计划任务、加管理员组或 SACL 写入解决权限问题。Receiver 启动仍使用已审的 native job breakaway；本轮不改变它，也不放宽 job 拒绝时的失败规则。

对已由 capdemo＋SYSTEM DACL 保护、管理员不能普通读取的既有目录，bootstrap 可用短暂启用的 SeBackupPrivilege 做只读 metadata/owner/DACL 句柄核验；不请求写权限、不读文件内容、不读取 SACL，finally 恢复原令牌 privilege。不能成功核验就停止，不夺取所有权或放宽 DACL。这是管理员本地 bootstrap 的只读检查，不改变非管理员 Receiver helper 的权限或已审 P/Invoke 集合。本轮编译/合成 ACL 测试与 DryRun 不能替代真实已配置 VM 上的安全重跑，后者未执行时明确记 NOT_EXECUTED。

capdemo 的 CurrentUser RemoteSigned 由 enroll 在该用户身份下核对；若已经是 RemoteSigned 就跳过。只有允许的未设置/Restricted 情况才执行这一条用户级设置；组织策略或其他不相容策略导致失败时，保留错误人工处理，不降级为机器级或 Bypass。不能在管理员自己的 CurrentUser 设置后误称已设置 capdemo。现场 capdemo 已经是 RemoteSigned，应安全跳过。

阶段一保留原有登录路径/默认防火墙开放，新增指定 SSH 通道和只允许 DC 的 Receiver 规则，并增加仅允许 DC 来源的 ICMPv4 type 8 echo-request 规则，供 DF MTU 探测使用，不开放其他来源的 ICMP。enroll 成功后，由操作者在目标机配置中将 enrollment_verified 改为 true，再回到控制台进行阶段二；真实 lockdown 同时要求该本地确认和交互输入 YES，届时关闭密码认证和旧宽规则：

```powershell
& 'C:\CapdemoBootstrap\host-bootstrap\bootstrap-windows.ps1' -Config 'C:\CapdemoBootstrap\bootstrap.conf' -Phase lockdown -DryRun
& 'C:\CapdemoBootstrap\host-bootstrap\bootstrap-windows.ps1' -Config 'C:\CapdemoBootstrap\bootstrap.conf' -Phase lockdown
```

可选 RDP 仅开启 NLA 并关闭 RemoteDesktop 防火墙规则，用户通过 SSH 隧道访问；不开放公网 RDP。重启需求由脚本明确提示。Windows 无监听程序的端口可能静默丢包；健康失败不能据此假设一定立即收到 connection refused。MTU 黑洞、job object、网络登录时 WMI 被拒、重复旧 ACL 写法触发 SeSecurityPrivilege，以及 Windows 11 默认执行策略的历史问题仍须分别识别。

### 11.5 DC 本地准备与登记

DC init 从已加载的 ssh-agent 中选择/核对专用公钥并导出 `.pub`，不读取私钥；核对操作者提供的 nats-server 版本与 SHA 后复制到 r1 私有工作目录。配置中的二进制必须是专用演示副本，不能引用其他采集实例的 store 或运行目录。先预演，再由操作者在 DC 本地执行。DC init/MTU 的配置模板以 host-bootstrap/bootstrap-dc.example.conf 为准，必须填写完整绝对路径、dc_user、DC IP 与期望 SHA。init 必须以 dc_user 本人运行并使用该账户的 ssh-agent，不通过 sudo 切换身份；MTU 路由管理是操作者明确授权的 DC 本地 root 操作。

```bash
bash /home/demo/demo-deploy/deploy/demo/host-bootstrap/bootstrap-dc.sh init --config /home/demo/bootstrap-dc.conf --dry-run
bash /home/demo/demo-deploy/deploy/demo/host-bootstrap/bootstrap-dc.sh init --config /home/demo/bootstrap-dc.conf
```

DC init 原子创建/合并 hosts.json 的 r1 记录；enroll 允许从仅有 r1 的部分清单起步，普通 check 仍要求完整 r1/r2/r3。已有 r1 push 收据的配置 pin 不会放宽：check 可在登记后对当前清单做只读检查，但 push、scenario 等有写入的操作仍要求清单和 known_hosts 与旧收据匹配；发生变化时须由操作者选择新的私有 DC 工作目录/清单，不能把旧收据改成新值。准备专用 known_hosts.demo 和公钥路径，以下全局参数每次保持一致（例如在 deploy/demo 目录执行）：

```bash
COMMON=(--hosts /home/demo/hosts.json \
  --known-hosts /home/demo/known_hosts.demo \
  --identity-public /home/demo/capstone_demo.pub \
  --dist /home/demo/demo-deploy/deploy/demo/dist)

# 登记码来自目标机控制台；这次粘贴只包含公开信息。
python3 demo.py "${COMMON[@]}" enroll 'CAPDEMO1:<目标机打印的完整一行>' --mtu-config /home/demo/bootstrap-dc.conf --mtu-sudo
```

对 r2/r3 分别执行一次。上例的 --mtu-sudo 只对 DC 本地 MTU helper 使用 sudo -n；非 root DC 账户必须由操作者事先明确授予该本地操作权限，工具不修改 sudoers，也不提示/接收密码。若本来就以 root 操作 DC，可省略这个开关；仍必须使用对应账户的专用 ssh-agent 与私有目录。enroll 验证 schema、校验和、公钥指纹和网络公钥一致后，固定 known_hosts，再用 agent 内的指定身份登录，做只读目录/OS/端口检查。Windows 仅允许前述 CurrentUser 执行策略例外，不远程改机器配置。MTU 子步骤只在 DC 本地运行 bootstrap-dc.sh：用 DF ping 二分探测，只有有充分的黑洞证据才为这个目标建立路由；不把全部 ping 丢失当成已测得小 MTU。结果写 probe_log，未知应明确报告。直接预演 MTU 子命令时须提供 --target-config 的绝对 JSON 路径，内容严格为 {"host":"待登记 IPv4"}；不把目标地址写在命令行。

需要路由时，通用 capstone-demo-mtu-routes.service 从 /etc/capstone-demo/mtu-routes.json 读取所有演示目标路由，执行独立 root-owned helper；不为每台目标生成不同 unit。路由记录保留已验证的接口、源地址与 gateway，不把已有网关路由改为 on-link。已有的手工 host route 或不同的 managed row 不覆盖，停止供人工处理；非 main 策略、多路径、onlink 等本版不支持的路由形态停止报告，不做猜测替换。探测地址只接受被登记目标，不修改默认路由、SG 或其他主机。工具不会把 SSH 网络成功等同大流量已经通过；登记后仍需要真实传输场景验证。

hosts.json 的新增记录原子写入；已存在且相同则跳过，已存在但不同则停止，不覆盖。enroll 返回成功后提示“可以运行 lockdown”；只有目标机执行阶段二并核对新通道之后，才继续：

```bash
python3 demo.py "${COMMON[@]}" check
```

### 11.6 一条 scenario 命令与源文件

scenario 使用新的逐场景专用子目录，先只按已有可信 PID 收据停止工具自己启动的旧传输进程，保留持续观测面板，再把原目录保留为存档。这里的“清空”是为新场景建立空目录，**不删除或改写旧文件**：三机新目录位于各自 workdir/scenario-runs/<UTC-id>，DC 的 scenario-records 保存本轮 hosts 快照和阶段收据。顶层 hosts.json 不改，Receiver 私钥留在对应主机，不搬到 DC，也不跨主机迁移。

新目录内依次执行 push → keygen → prepare → start-receivers → run → verify → stop → collect；NATS 仍只监听 127.0.0.1，使用本轮独立 store。失败时保留已完成阶段、退出码、错误和收尾结果，不把没有执行的阶段写成通过。用户源文件不会作为远端清理对象。

```bash
python3 demo.py "${COMMON[@]}" scenario normal \
  --nats-server /opt/capstone-demo/r1/nats-server --source /home/demo/input/source.bin

python3 demo.py "${COMMON[@]}" scenario malicious \
  --nats-server /opt/capstone-demo/r1/nats-server --source /home/demo/input/source.bin

python3 demo.py "${COMMON[@]}" scenario kill-r3 \
  --nats-server /opt/capstone-demo/r1/nats-server --source /home/demo/input/source.bin --after-chunks 4
```

--source 优先于 SRC 环境变量；二者都没有时使用默认公开 fixture。SRC 用于兼容现场 scenario.sh，例如先 `export SRC=/home/demo/input/source.bin`，再执行相同 scenario 命令。显式路径和 SRC 都做普通源文件校验，不将文件内容或秘密打印到命令行。

normal/malicious 预期是三条 lane PASS；kill-r3 的预期是 r1/r2 PASS、r3 receiver_unreachable 且 fault_effective=true。工具必须打印 run-receipt.json 中实际的 fault_effective；false 或未知不能报告为有效故障场景。被杀 r3 的实际 lane 状态仍是 FAIL，预期故障成功不把它改成 PASS。`after-chunks` 应小于文件总块数，太小文件可能在停止完成前就已传完；检查时序收据，不凭发出 stop 命令判断故障有效。

### 11.7 cp2 从 root 迁移到 capdemo（仅人工步骤）

当前 cp2 的 root 配置保持现状；本轮没有连接、迁移或宣称迁移完成。迁移安排在非采集窗口、带外控制台可用时，由操作者执行：

1. 保存当前 hosts、构建身份和证据哈希，按原 PID 收据 stop 旧演示角色，并确认旧 Receiver 已停止、端口空闲。不要按名称 kill，不操作正式采集进程。
2. 在 cp2 以控制台 root/实际管理员运行新的 Linux prepare，选一个属于 capdemo 的全新 0700 工作目录。保留原 root 公钥登录和防火墙路径，先 dry-run；原 root workdir 保留为只读审计存档，不对其中私钥递归 chown、复制或上传。
3. 从 cp2 控制台取得新登记码，用 DC 的独立新演示清单/工作目录登记并验证 capdemo 公钥登录。enroll 不覆盖已有不同的 r2 条目；若原清单 r2=root，先备份清单，再由操作者明确选择新的清单。host key 不能因账户迁移被自动信任为新值。
4. 在新场景目录重新 push + keygen；Receiver X25519 私钥由 capdemo 在 cp2 本机重新生成，旧私钥不跨主机、不回传 DC。新 manifest 必须使用新公钥；不要把 root 的旧会话输出、ledger 或密钥当作新会话继续运行。
5. demo.py check 和新场景验证通过后才在 cp2 本地执行 lockdown，核对实际 root 登录政策和拟删除防火墙规则。确认新通道可靠后由操作者决定旧 root 演示目录的保留期限和旧凭据撤销，不让工具自动删除证据或禁用整个 root 账户。

### 11.8 本轮验证边界

离线测试覆盖登记码 schema/校验和、host-key 不一致拒绝、清单原子更新、命令生成、预演输出和 scenario 的 source/fault 回执。Windows 工作机只执行预演与离线函数/mock/C# 编译测试，没有实际运行 bootstrap；没有在此机器真实修改 sshd、防火墙、账户或服务。Linux 的完整 prepare→enroll→lockdown 只可在一次性本地 VM/容器内执行；若交付环境没有这样的隔离条件，回执必须记为 NOT_EXECUTED，不能用 mock、WSL 的现有工作发行版或 dry-run 冒充。

本轮测试原始输出、首次失败及修正、精确 PASS/FAIL/SKIP/NOT_EXECUTED 和受保护文件/dist 的 SHA 核对随交付提供。没有 SSH 到真实服务器、不接触真实密钥、不部署；现场 Windows 的实际既有配置安全重跑以及新 Linux 机器的一键流程仍需操作者在审查后独立验证。完成候选包后停止等待审查。


## 12. 正式功能：多 Receiver 会话观测面板

本轮在现有 `transferctl console` 内扩展 `transferctl session`。它用于实时运维、会话回放取证和演示；不是另一个部署工具。复用 loopback 检查、token 会话登录与 CSRF、内嵌 consoleui 资源、现有 redact、只读 replay 上限和 evaluation 的事件链/MAC 校验。面板只有登录和登出可以 POST，没有暂停、重试、隔离、停止、发布任务或其他控制接口。旧 batch console 仍使用 8787，session 默认 8788。

### 12.1 在 DC 查看当前会话或回放场景

场景的 `push` 会将 `transferctl` 和 helper 放在 DC 的 `scenario-runs/<id>/`，并在该目录留下已校验的 push 收据。`dashboard --replay <id>` 直接使用这份可执行文件和收据核对 SHA，无须向基础目录再次 push，也不会操作 r2/r3。原有 `target already exists` 拒绝继续保留；不覆盖已有 dist、evidence 或 Receiver 私钥。`dashboard` 只在 DC 本机通过已校验 helper 启动 transferctl，不改变 SSH、防火墙、账户或系统服务。

面板进程管理使用当前已审工具包随附的本地 Linux helper，显式限制为该场景内 dashboard 的 start/status/stop；旧场景里的 helper 保持原字节。可执行文件始终使用场景原有 push 收据核对，不会替换它。新构建的、同样经过 SHA 校验的 build-info 包含 `session_metadata_flags=hosts-file,read-only-file`，才传入新的主机信息参数；旧构建没有此标记时仍可回放，但会明确打印 legacy 提示，并保持该二进制原先内嵌的 UI 和 OS 信息能力。旧二进制不能凭 Python 更新获得新的英文界面；要用本轮界面请运行一次新 push 的场景，不覆盖历史场景文件。

```bash
# COMMON 沿用前文的 hosts/known-hosts/identity-public/dist 文件参数。
python3 demo.py "${COMMON[@]}" dashboard

# 明确指定 scenario-runs 下的一个 ID；不是任意文件系统路径。
python3 demo.py "${COMMON[@]}" dashboard --replay 20261019T100000Z-1234abcd

# 只有用户要求校验 audit MAC 时，才给 transferctl 传本会话的 secret 文件路径。
python3 demo.py "${COMMON[@]}" dashboard --replay 20261019T100000Z-1234abcd --verify-mac

# 从场景开始就实时观看：push 完成后、run 开始前启动面板。
python3 demo.py "${COMMON[@]}" scenario malicious \
  --source /home/demo/input/source.bin --nats-server /opt/capstone-demo/r1/nats-server --dashboard

# 只关闭面板；不停止 Receiver、Agent 或其他传输进程。
python3 demo.py "${COMMON[@]}" dashboard --stop
```

不传 --replay 时，优先查看当前 workdir/events.jsonl；当前目录没有 events 时选择最新的 scenario-runs/<id>，且不会因最新场景缺失证据就悄悄回退到旧场景。--replay 只接受一个规范 ID。`scenario --dashboard` 在建好专用目录并完成 push 后启动 live 面板，此时 events.jsonl 可以尚未生成；页面显示等待事件，随后增量读取真实增长日志。面板同时读取场景内的 run-receipt.json 和 scenario-records/<id>.receipt.json，后者尚未生成时等待并在后续刷新中读取。`scenario-records/<id>.hosts.json` 提供已有公开 OS 类型；Windows ProductName 的原字符串仅作为版本提示，不把其中的 Windows 10 自行改写为 Windows 11。面板不修改回执、日志或 checkpoint。

dashboard 用操作系统随机源生成 session-control-token.txt，模式 0600，固定放在 DC 的 **基础** 0700 私有目录；可执行文件、PID 和 stdout/stderr 则保留在对应场景目录。基础目录的 dashboard-receipt.json 记录这个精确归属，停止时只使用该目录的受管 PID 身份。默认对已有 token 仅校验 owner/模式/大小，不由 Python 读取、打印或写入 URL；第 13.2 节的显式 --show-token 是仅限当前可信终端的例外。面板登录时在浏览器输入该文件中的 token，不把它放在命令行、截图、日志或证据包中。页面不会显示 token、transfer secret 或私钥。--verify-mac 只传 transfer-secret.txt 的文件路径，Python 不读取其值；不传时顶部必须明确显示 MAC 未校验，不能将“哈希链有效”理解为“已完成带密钥的来源认证”。

工具打印下面的 SSH 隧道和 loopback URL，DC 地址来自 hosts.json：

```bash
# 在操作者自己的电脑运行；不是在 DC 再执行 SSH，也不是工具自动连接。
ssh -L 8788:127.0.0.1:8788 -p 53808 root@<DC-IP>
```

然后访问 http://127.0.0.1:8788/。上例沿用现场 DC 的 SSH 端口和 root 入口；若操作者改了 DC 账户或端口，应按实际已有加固配置调整隧道，不让面板改主机配置。监听参数只允许 loopback；不提供公网监听、CDN、外部字体、遥测或页面外部网络资源。Receiver /status 是 transferctl CLI 显式提供 --receivers 时的可选只读探测，带超时；demo dashboard 默认不启用这项探测。

dashboard 使用独立的 .dashboard.lock，因此可以在 run/scenario 持有传输操作锁时启动。`scenario --dashboard` 正常结束或失败后继续保留面板，场景收尾仅停止原有传输进程并 collect；用 `demo.py dashboard --stop` 或基础配置下的 `demo.py stop` 关闭面板。即使基础目录没有 push 收据，也可以只按基础目录的归属回执停止场景内的面板，无须联系 r2/r3。若基础目录本身有 push 收据，`stop` 随后仍按原顺序停止那份配置下的工具进程。全部停止操作依赖 PID 收据、进程 start_ticks、exe、cwd 与 pidfd 身份验证；不按名称查杀，也不接受用户传入 PID。再次启动面板时，只有先确认原受管面板已经退出，才把它自己的 pid/log/receipt 归档到 dashboard-history，保留 token 与其他证据。端口被占用、身份不符或存在无法归属的旧面板证据时停止报告。

### 12.2 独立 transferctl session 用法

系统功能不依赖 demo.py。由操作者预先在自己的 0700 控制目录准备 0600 token 文件，然后运行：

```bash
transferctl session --events /absolute/session/events.jsonl \
  --checkpoint-dir /absolute/session --listen 127.0.0.1:8788 \
  --control-token-file /absolute/private/session-control-token.txt

transferctl session --replay /absolute/scenario-runs/<id> \
  --listen 127.0.0.1:8788 \
  --control-token-file /absolute/private/session-control-token.txt
```

可选 --receipt-file /absolute/scenario-records/<id>.receipt.json 输入公开场景回执；可选 --hosts-file /absolute/scenario-records/<id>.hosts.json 输入公开主机快照；可选 --read-only-file 输入公开只读检查回执，在 hosts 没有 OS 时回退并保留原 ProductName；可选 --secret-file /absolute/session/transfer-secret.txt 校验 audit MAC。文件必须按现有 console/replay 的路径、类型、权限和大小约束提供。不要将控制 token 和传输 secret 混用。Live tail 增量处理完整行，半行等待补齐；遇到截断或文件轮转要显示新的来源/完整性状态，不能沿用上一份日志的“已验证”。超过读取字节或行数上限会明确显示截断；这时全会话完整性不能宣称已验证。

### 12.3 四个视图、诊断与 S/O 精度

页面默认英文，四个视图使用 Overview、Timeline、Agents、Events 等说明性标题，默认中性浅色，也可切换深色。会话总览显示各 lane 的状态、原因、分块结果计数、requeue、最终校验和摘要，以及 verified=N/M。时间线按秒汇总，支持缩放/悬停和点击证据；小数量的 rejected/failed 等非 completed 结果保留可见标记，悬停显示真实计数，计数本身不变。故障开始/完成来自实际回执，lane 终态/隔离/降权来自事件。事件检查器可按 lane、agent、chunk、类型和原因筛选，同一 chunk 的跨 lane attempt 历史不会相互合并。页面中的路径、ID、错误和事件 payload 都经过现有 redact。

Agent 视图只画准确记录的 Security Trust / Operational Reliability 数据点，不估算、不插值。旧日志若只包含终态 checkpoint，最多显示该次准确快照；不足以重建的曲线留空并说明原因。新的 coordinator `-trust-snapshot-interval` 默认 0，关闭时不增加快照事件；只在 multi-receiver 路径显式开启。demo coordinator 显式设置 2s，周期事件记录现有账本里的数值、状态、时间和来源，不新增信任计算、不改权重、阈值或证据分类。有限周期的采样不能证明采样间没有波动，最后一次 O=1 也不能证明整个会话 O 从未下降。

诊断规则只给出“可能 / 建议检查”，每条提示附对应时间段或事件的入口：write_failed 密集、多个 lane 同一完成块数后失败、失败早于故障注入、lease/过期结果集中，以及长时间降权而未隔离。没有规则触发时仍显示 “N checks · none triggered”，展开可检查全部规则；无障碍标签同时说明规则确已执行。提示不是根因判定，也不改变任何结果或证据语义。旧 84/128 账本预算 fixture 应能同时显示前两条提示；黑洞 fixture 显示 r1/r2 verified、r3 failed/receiver_unreachable，不能把预期故障改写成 PASS。

### 12.4 验证与限制

本轮复用本机集成运行产生的公开事件、checkpoint/manifest 与回执生成 replay fixture，并在真实增长的本机三 lane 日志上持续刷新，核对最终统计与回放一致。来源 commit、原始 SHA、解压大小、转换步骤和保留范围随 fixture provenance 记录；不得把本机 fixture 叫作现场服务器采集。第四轮交付英文截图：malicious 与 blackhole 各包含浅色/深色 Overview、Timeline、Agents、打开详情的 Events 和 1920×1080 Presentation，另附不超过 30 秒的公开回放录屏。哈希链断裂、删除或篡改必须醒目显示首个断点，不能仍显示已验证；没有提供 MAC key、旧日志缺字段、行/字节上限或证据缺失都按实际限制显示。

面板是只读观测，不解决 Receiver 每块重写/fsync 的扩展性、不取消在途任务、不改 lease/attempts，也不能从稀疏旧日志精确还原没有记录的信任值。它不读取 Receiver 私钥，不改变 Receiver 校验或结果分类。新 dist、完整回归/race/离线/静态测试的实际结果和未执行项以本轮最终回执与原始输出为准。未 SSH、未部署，当前采集文件不变；交付后等待审查。

## 13. 持续 live 会话、显式显示登录凭据与公开 ZIP

### 13.1 同一面板跟随下一场景

新构建的已校验 build-info 增加 `session_follow_v1=true`。第一次 `scenario ... --dashboard` 在 push 后启动一个 `transferctl session -follow-dir <BASE>` 进程，二进制、PID、exe/cwd 和日志留在第一个场景目录；BASE 的 `session-view-current.json` 只包含 `capstone-session-follow-v1` schema 和规范 scenario_id。后续每次场景 push 后，工具只原子更新这个指针，复用原受管进程、loopback URL 和认证状态。即使后续 scenario 没有再次写 --dashboard，已有的 follow 面板也继续跟随。场景启动归档和 stop/collect 均保留面板；操作者用 `dashboard --stop` 或明确的 `demo.py stop` 关闭它。指针不包含路径、命令、凭据或远端 URL。

认证默认绝对有效期 8 小时、空闲有效期 2 小时；认证后的自动刷新属于活动，会重置空闲计时，但绝不会延长绝对有效期。过期后重新登录即可，不需要重启服务器或重新传输文件。可在首次启动时配置，例如：

```bash
python3 demo.py "${COMMON[@]}" scenario malicious \
  --nats-server /opt/capstone-demo/r1/nats-server --source /home/demo/input/source.bin \
  --dashboard --session-ttl 8h --session-idle-timeout 2h
```

demo 参数只接受正整数秒/分钟/小时（s/m/h），分别不能超过 24h。独立 Go CLI 的 duration 语法以其帮助为准。已运行面板的认证参数不能靠更新指针修改；若显式参数不同会拒绝，需先由操作者 `dashboard --stop` 再启动。旧候选二进制没有 follow 能力时不会被覆盖或悄悄替换，不能作为新的持续 live 面板；历史 replay 仍使用历史场景自己的已校验二进制并打印 legacy 限制。新二进制行为不会追加入旧二进制内嵌资源。

### 13.2 --show-token 只用于当前可信终端

默认不读取或打印 token 的值。需要在 DC 控制台当场登录时，可明确选择：

```bash
python3 demo.py "${COMMON[@]}" dashboard --show-token
python3 demo.py "${COMMON[@]}" scenario normal \
  --nats-server /opt/capstone-demo/r1/nats-server --dashboard --show-token
```

此开关要求当前 stdout 是 TTY；重定向、管道、tee 和非终端输出被拒绝。成功启动或复用后，只在当前终端的警告与分隔线之间显示一次凭据；不写回执、应用日志、URL、collect 目录、导出 ZIP 或证据文件。请使用自己可信且未录制的终端，不录屏、不分享该行，也不要把命令输出粘贴进报告。工具无法识别操作者终端之外的录像或转录软件，TTY 要求不能替代这一操作约束。`--show-token` 不能与 `dashboard --stop` 合用；scenario 中必须同时使用 --dashboard。

### 13.3 DC 上只导出公开观测证据

```bash
python3 demo.py "${COMMON[@]}" export-session 20261020T100000Z-1234abcd \
  --out /home/demo/exports/session-20261020.zip
```

export-session 是 DC 的纯本地操作；它不创建 SSHTransport、不访问 r2/r3，不执行远端命令。全局 COMMON 中的 known_hosts、公钥和 dist 参数为现有 CLI 格式保留，导出分支不会读取它们。输入目录只读；输出必须是新 ZIP，父目录不能经过符号链接/reparse point，原子发布且绝不覆盖已存在文件。命令打印 ZIP 的完整 SHA-256，供复制到 Windows 后核对。

ZIP 严格只包含下面的路径：

- `scenario-runs/<id>/events.jsonl`；
- 最多三份 `scenario-runs/<id>/coordinator-checkpoint.json.r1|r2|r3`；
- `scenario-runs/<id>/manifest.public.json`，只保留会话、分块数量、大小、摘要等公开头部，去掉 chunks 和 key_envelopes；
- `scenario-records/<id>.hosts.json`，只保留 Receiver ID 与 linux/windows 类型；
- 可选 `scenario-records/<id>.receipt.json`，仅含公开场景/故障标记，其中故障起止从本地 run 回执合入；它明确是未签名的操作者观测；
- `session-export.json` 清单和覆盖全部其他文件（包括该清单）的 `SHA256SUMS`。SHA256SUMS 不对自身递归求哈希。

events/checkpoint 的原字节不变，保留 event_hash、audit_mac、checkpoint_mac 和公开 key_id，以供后续完整性检验。清单 SHA 只校验传递后的字节一致性，不充当来源签名。公开 manifest 头部和回执是明确的展示投影，不伪称重新认证了完整原始 manifest。ZIP 不带 MAC 密钥；未另行提供密钥时页面必须继续显示 MAC 未校验。

实际场景目录中正常存在的 transfer-secret.txt、Receiver 私钥、token、源文件、输出文件、二进制、私有 keyring 和非白名单日志，全部按固定文件名白名单排除，**不打开或扫描其内容**。这与“把私密文件混入待导出候选”不同：候选路径不在白名单、白名单 JSON 中出现 private_key/secret/token 等私密字段、重复字段、私钥文本，或输入是链接/读取时变动时，都拒绝导出。Windows replay ZIP 入口同样拒绝私密或额外条目、路径穿越、大小超限、大小写冲突和哈希不一致，不会连接 ZIP 中的任何主机。

上限为 64 个条目、总展开大小 96 MiB；events 最多 32 MiB/20,000 行，其他文件最多 8 MiB。导出时超限直接拒绝，不静默截断。将 ZIP 手动复制到 Windows 后，用新 dist 中的 transferctl 本地打开：

```powershell
Get-FileHash -LiteralPath 'C:\Evidence\session-20261020.zip' -Algorithm SHA256
.\transferctl.exe session --replay-zip 'C:\Evidence\session-20261020.zip'
```

此本地 replay 模式自动使用临时私有 token 并在启动终端显示登录方式；访问仍只限 loopback。它不会从 ZIP 载入登录凭据、远端 URL 或控制指令。静态资源全部内嵌，断网时也可使用。会话结束后的证据 MAC 校验与可信来源判断仍应按照原始密钥与审查流程单独完成。

## 14. 第四轮界面与键盘使用

第五轮静态站的构建、去敏感导出、完整性声明边界、操作者自行部署步骤，以及 Live Tunnel 的当前兼容性限制，见 [纯静态回放站说明](../../docs/transferctl-static-replay.md)。`build.sh static` 只在本地生成和扫描 site，不登录或部署；`publish-replay` 只读本机已保存会话，不访问其他主机。

中性浅色为主主题，深色可选；只保留一个完整性标签，点击查看链/MAC、断点、读取上限与全部警告。Overview 的状态条、固定 Flow 和 Receivers 表共用一个回放时间游标；历史未记录的字段显示 not recorded，末尾与原汇总一致。其他分析视图和诊断仍覆盖完整已加载会话。

Flow 只画真实结果出现过的 agent→Receiver 边，固定正交视角；可平移和缩放，不自由旋转。节点外的名称、状态与环形仪表在静态截图中也可读。WebGL 不可用或偏好减少动态时自动用等价 SVG，时间滑块仍可用。Timeline 支持拖选/滚轮缩放、双击复位；Agents 同步 crosshair 只显示准确已记录采样；Events 虚拟滚动支持 20,000 行，过滤条件进入 URL，右侧抽屉显示跨 lane attempt 与脱敏 API 事件 JSON。

按 1–4 切换视图，/ 聚焦搜索，←/→ 步进回放，Space 播放/暂停，Esc 关闭详情，? 查看快捷键。Presentation 放大字体、隐藏导航和次要信息，适合 1080p 投影。ID/哈希可复制，完整时间与 ID 可悬停查看；普通信任值只保留两位小数。设计系统见 `docs/transferctl-session-design.md`，测试实测性能、axe 结果、两种色盲模拟与禁止清单逐项自查随审查包提供，不用口头保证替代。

## 15. 终端实时进度（只读显示）

`demo.py` 的全局选项 `--progress {auto,live,plain,off}`（默认 `auto`，写在子命令之前）只控制终端显示，不改变判定、退出码、证据、`expected_outcome` 或已有 JSON/日志输出：

```bash
python3 demo.py "${COMMON[@]}" --progress auto scenario normal \
  --nats-server /opt/capstone-demo/r1/nats-server --source /home/demo/input/source.bin
```

- `auto`：stderr 是 TTY 时为 `live`，否则为 `plain`；`TERM=dumb` 视为非 TTY。
- `live`：ANSI 原地刷新。每个阶段（preflight、push、keygen、prepare、start receivers、transfer、finalizing、verify、stop、collect evidence）显示 spinner、已用时间、r1/r2/r3 各自状态，结束打印 ✓/✗ 和耗时。push 显示每台主机的文件数、字节数和速度；r2/r3 走一次 scp，scp 不提供字节级进度，所以完成前显示 `0/9` 和已用时间，完成后显示全部字节和平均速度。窄于 72 列自动简化，面板行数不超过终端高度。Ctrl-C 时恢复光标，清理仍按原逻辑执行。
- `plain`：无 ANSI 码，阶段变化时各打印一行，运行中每 5 秒打印一行汇总。
- `off`：与没有进度显示时完全相同。

传输面板每秒追加读取 Coordinator 的 `events.jsonl`，只读、不加锁（lane 取自 `metrics.receiver_id`），显示每条 lane 的进度条、已校验块数、百分比、MiB/s（最近 10 秒）、ETA 和状态，以及每个 Agent 的 S/O、状态、完成块数和最近 5 条重要事件。事件日志里没有 finalizing 事件。lane 的全部块都已校验、但还没有 `receiver_lane_final` 时显示 `finalizing: verifying whole file (inferred)`；只读读取的 `coordinator.stderr.log` 一旦出现 `LANE_FINALIZING receiver=rN`（Coordinator 在 Receiver `/status` 返回签名的 `lifecycle=finalizing` 时打印），就去掉 `(inferred)`。显示代码不发起任何额外的 `/status` 请求。

结束后打印总结表：每条 lane 的结果、耗时、平均速度、拒收数和重传数（取自 `LANE_SUMMARY`），以及 `demo-report.json` 中输出 SHA-256 是否与源文件一致；还有每个 Agent 的最终 S/O 和运行目录。显示内容会屏蔽非 loopback 的 IPv4/IPv6、URL 和类似 secret/token 的键值；live dashboard 提示只给出 `127.0.0.1:8788`。显示代码出错时 live 降级为 plain，plain 再出错则关闭，异常不会传到演示流程。

### 15.1 第二轮：控制台日志、展示模式和总结表列

- **live 模式不再把原有 JSON 打在面板中间。** live（或 `--present`）模式下，如果 stdout 是终端，工具原有的全部 stdout 输出（push/check、verify、stop 的 JSON，scenario 结果和 `scenario fault_effective=` 行）逐字节追加写入运行目录里的 `demo-console.json.log`（0600，O_APPEND/O_NOFOLLOW），屏幕上只保留阶段行和面板，结束时打印一行 `full output: <路径>`。在拿到运行目录之前产生的输出先在内存里缓存，拿到后按原顺序写入；如果始终没有可用路径，或者写文件失败，就照原样输出到 stdout，内容不会丢失。stderr（例如 `STOP ...`）始终留在屏幕上。plain、off 模式和非 TTY stdout 的输出逐字不变。dashboard 登录凭据（`--show-token`）在 passthrough 区块里直接输出到终端，绝不写进日志。
- **`--present`**（全局选项，只影响显示，不能和 `--progress off` 一起用）：屏幕上不出现绝对路径、用户名、IP（包括 127.0.0.1）、主机名或 scenario 目录名，主机显示为 `r1 (Debian)`、`r2 (Ubuntu)`、`r3 (Windows 11)`，运行目录只显示 `evidence saved`。在 present 模式下，stdout 是终端时同样写入控制台日志，stderr 也会做同样的屏蔽。OS 名称取自只读预检返回的附加字段：Linux 读 `/etc/os-release` 的 `ID`，Windows 读 `CurrentBuild`。build ≥ 22000 显示 Windows 11（Windows 11 的 ProductName 仍然写 "Windows 10"）；拿不到 build 号就只显示 "Windows"。证据里的原始 `product_name` 不变。
- **总结表**：`final rejected` 和 `requeues` 来自 Coordinator 的 `LANE_SUMMARY`；`hash rejections` 统计 `events.jsonl` 中该 lane `status=rejected` 且原因为 `hash_mismatch` 的结果。`LANE_SUMMARY` 的 rejected 是最终状态为 `StateRejected` 的块数（`internal/scheduler/scheduler.go:974-985` 的 `Counts()`，在 `cmd/coordinator/multi.go:629-631` 打印）。当前代码没有任何路径会把块设为 `StateRejected`：Receiver 拒收经 `retryOrFail` 回到 pending 并让 `Requeues` 加一（`scheduler.go:854-875`、`1031-1043`），所以这一列实际总是 0。
- **面板**：agent 行改为 `a4 S 0.23 O 1.00 quarantined 66 done 3 rejected`，live 模式下 quarantined 显示红色、deprioritized 显示黄色，plain 模式不加颜色。`recent events:` 区域始终显示（没有事件时显示 `(none yet)`）；hash_mismatch、quarantine、receiver_unreachable、lane failed 和 paused 每一类最新的一条都会保留一行，不会被之后的普通事件挤掉。终端行数不够时先压缩 agent 行，再缩减事件行。

## 16. Live presentation flow（考官面前只跑传输）

`scenario prepare` 先完成 preflight、push、keygen、prepare、start receivers，然后**保留** Sender 和三台 Receiver 运行，记录 `scenario-records/<ID>.prepare.receipt.json` 和单次使用的指针 `prepared-current.json`。之后 `scenario normal|malicious|kill-r3 --prepared` 只执行 transfer、verify、stop、collect；场景类型（malicious Agent、kill-r3）在这一步才指定，因为它们原本就只影响 run 阶段。

提前准备（考官到场前完成，大约 90 秒）：

```bash
python3 demo.py "${COMMON[@]}" --present scenario prepare \
  --nats-server /opt/capstone-demo/r1/nats-server --source /home/demo/input/source.bin
```

考官面前执行（任选一个场景）：

```bash
python3 demo.py "${COMMON[@]}" --present scenario normal --prepared \
  --nats-server /opt/capstone-demo/r1/nats-server
python3 demo.py "${COMMON[@]}" --present scenario malicious --prepared \
  --nats-server /opt/capstone-demo/r1/nats-server
python3 demo.py "${COMMON[@]}" --present scenario kill-r3 --prepared --after-chunks 48 \
  --nats-server /opt/capstone-demo/r1/nats-server
```

放弃已准备的场景（停止并收集它的受管进程）：

```bash
python3 demo.py "${COMMON[@]}" scenario discard --nats-server /opt/capstone-demo/r1/nats-server
```

限制和保留的校验：

- **同一时间只能有一个已准备的场景，而且只能用一次。** 三台 Receiver 监听固定端口；run 要求全新的 NATS store，prepare 也是单次使用。指针在场景加载后、传输开始前就被消费，传输失败也要重新 prepare。下一个场景需要再执行一次 `scenario prepare`（约 90 秒，可以在讲解时进行）。新的 `scenario prepare` 或完整的 `scenario <kind>` 会先自动 discard 尚未使用的已准备场景，避免进程残留。
- **有效期：**prepare 生成的会话密钥信封有效 24 小时（`cmd/sender/main.go:50` 的 `-envelope-valid-for`，demo 没有覆盖）；Receiver 会话保留 24 小时，从 start receivers 开始计算（`cmd/receiver/main.go:51` 的 `-session-retention`）。每次 prepare 都会新生成 Receiver 密钥，有效 30 天（`cmd/receiver-keygen/main.go:22`）。所以传输必须在 prepare 后 24 小时内开始，建议在演示前 1 小时内准备。旧的 base workdir 密钥（例如有效到 2026-11-16 的那一组）与这里无关。DC 重启、Sender 或 Receiver 退出后，已准备的状态失效：run 会检测到并失败，这时先 discard 再 prepare。
- **校验没有绕过：**`--prepared` 仍然用 hosts 快照重建 runtime，`Demo()` 会核对 push 收据中的 hosts、known_hosts 和公钥 SHA；run 会重新执行 `require_push`（每台主机的 bootstrap 哈希和全部已推送文件的 SHA-256，SSH 仍使用 pinned known_hosts）、`prepared()`（source.bin 和 manifest 的 SHA 与 prepare 收据一致）、Receiver `/health`、Sender 存活检查，以及 nats-server 与 base 的 SHA 比对。之后照常执行 verify（输出 SHA-256）、stop、collect，并写入 `<ID>.receipt.json`。这份收据的 phases 包含 prepare 阶段，`expected_outcome` 的判定不变。
- 单独执行 `run` 子命令同样显示实时面板，但它需要一个全新的 base workdir（push 拒绝重复执行），所以现场推荐使用上面的 scenario 流程。

## 17. 多接收端 Coordinator 的两项可选优化（来自 S2）

S2 分支上的两项优化（`6a04e04` `-dispatch-saturation-break`，`e8e71b2` `-checkpoint-min-interval`）已移植到一对多路径 `cmd/coordinator/multi.go`，实现在 `cmd/coordinator/multi_f2.go`。两个 flag 在 Coordinator 里默认关闭，单接收端主循环（`main.go`）不读取它们。`demo.py` 启动多接收端 Coordinator 时传 `-checkpoint-min-interval 1s -dispatch-saturation-break`。新构建的 `build-info.txt` 里写有 `coordinator_multi_options=...` 一行，Coordinator 启动日志会打印 `MULTI_RECEIVER_OPTIONS checkpoint_min_interval=1s dispatch_saturation_break=true`。

- **`-dispatch-saturation-break`**：一轮发布里某块 WAIT 之后，如果这次选择的 trace 显示每个 Agent 都因 Agent 级原因被排除（容量满、slot 用尽、probation 在途限制、心跳过期、未注册、已吊销、冷却中、已隔离），就结束本轮。所有 lane 共享同一个 Agent 账本、Config、Policy 和 inventory，所以同一时刻对其他 lane 的所有块也是同样结果。剩余条目仍按原顺序执行 `drainProbes()`、全局和 lane 的准入检查，每个本应走到选择的条目都给它自己 lane 的 `State.SelectionCount` 加一。因为每条 lane 有自己的 `SelectionCount`，而且 probe 结果可能在本轮中途暂停某条 lane，所以不能像单接收端那样只加一个总数。结果是只有各 lane 的 `State.LastDecisionTrace` 会不同。
- **`-checkpoint-min-interval 1s`**：每条 lane 各自节流按事件写入的 checkpoint（超时、派单、结果）。lane 结束（verified 或 failed）、全部块到达终态、lane 失败时，以及主循环退出后的保存都不经过节流。少写 checkpoint 只影响 Coordinator 崩溃后能从多近的位置恢复；恢复时仍按每台 Receiver 的签名快照对账，不会反过来影响调度。
- 没有修改 `internal/scheduler`，块校验、整文件校验、签名状态和 fail-closed 规则都不变。决策等价测试见 `cmd/coordinator/multi_f2_equivalence_test.go`。
- 旧的 dist（没有这两个 flag）配上这个版本的 `demo.py` 时，Coordinator 会以 "flag provided but not defined" 启动失败（fail closed）。请使用本提交重建的 dist。
