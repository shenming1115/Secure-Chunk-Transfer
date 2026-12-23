# A字段与外部格式对照（静态，不冒充运行结果）
freeze=91402b2fd4d28f0fe480865b88e45e5e48c1c963；analysis=fee5de2dca522346d4492f210ff82720889b1fc8。源文件从stage0-linux-build-lf/source只读；Linux工具实际版本/输出仍UNKNOWN，解析失败停止而非猜值。

| 读取/输出 | 类型、来源及代码用途 |
|---|---|
| Sender /health | internal/sender/server.go:151,164–166 GET200 body ok+LF；无SHA字段、无认证健康证明 |
| Sender /chunk | server.go:152,169–195,250–262 legacy query offset/size是非负/正十进制，范围有限，Content-Length=size；DC未来读三个256KiB样本，不新增endpoint/不依赖Range header |
| fixture生成CLI | stage1-wan-manual-review/sg-wan-sender-start.sh:146–149公共key/IV+openssl enc AES256CTR nosalt；本代码零输入64MiB（D3），不用真实secret |
| Sender CLI | cmd/sender/main.go:28–29,188–198：file/listen、legacy模式；日志在实际绑定前，只能ss佐证，不读Go JSON |
| batch/fixture/identity JSON | 新外层schema（sg-batch-config/start/end、public-fixture64-v1），不是Go字段；完整SHA、样本offset/size/SHA、clock、资源、单位身份、guard终止时间、log SHA |
| BIRD row | birdc show protocols upstream_v6，整行比较name/proto/table/state/since/info，要求Established；verbose all原样保存；不把since变成绝对时间，不调用configure/restart |
| systemctl show | --all --property输出逐行key=value；Id/LoadState/ActiveState/Description/InvocationID/MainPID/ExecMainPID/ExecMainStartTimestampMonotonic/ControlGroup/Result等必需，不接受缺键当空值 |
| unit依赖/寿命 | BindsTo+After guard、guard RemainAfterExit=no、RuntimeMaxSec有限、Restart=no、KillMode control-group/OOM stop；typed资源核对后负载 |
| busctl | get-property org.freedesktop.systemd1 /org/freedesktop/systemd1/unit/escaped org.freedesktop.systemd1.Service KEY；输出t uint64，精确比较CPUQuotaPerSecUSec=percent*10000、CPUWeight、MemoryHigh/Max/SwapMax、TasksMax |
| /proc/PID/stat/cgroup | stat最终右括号后字段22为starttime（rest[19]）；cgroup-v2一行0::/path；PID和starttime/cgroup/exe联验，不仅PID |
| cpu.stat | flat key-value integer：nr_throttled/throttled_usec起止与delta（usec），没有字段UNKNOWN停止；自身限流计数不包括ancestor quota，因此DC总slice亦需单独采集 |
| memory.events / vmstat | memory.events的oom/oom_kill；/proc/vmstat的oom_kill host增量；不是内存字节数。任何增量停止 |
| PSI / MemAvailable | /proc/pressure/{cpu,memory,io}与cgroup *.pressure：some/full，avg10/avg60/avg300/total键；/proc/meminfo MemAvailable第二列KiB；不把缺字段当0 |
| ss | ss -H -lntp带sport9000过滤，必须唯一198.51.100.7:9000且pid=所属Sender；实际格式不符停止，不能扫杀外来进程 |
| ip -4 -json address | JSON数组ifname、addr_info[*].local，SG地址唯一映射接口；不改地址/路由 |
| UFW | status verbose active、show added规则文本；shlex读取本条argv、comment；人工baseline SHA+source-only审阅回执；only新exact src/dst/interface/tcp9000 rule ownership可rollback，全部其他规则不动 |
| guard-stop.txt | 新JSON，utc/monotonic/last_healthy_utc/reason/abnormal；缺失/突然死亡补异常标记，不伪造最后健康点 |
| cpu/guard logs | 健康guard.jsonl含UTC/BIRD整行含since、各host/cgroup avg10与MemAvailable；guard-metrics.jsonl另存monotonic/cpu.stat/oom计数；异常guard-anomaly.json为完整snapshot+最近readonly原输出，fsync/SHA保留 |
| commands compact SHA | 仅循环重复readonly command记argv/exit/stdout_sha256/stderr_sha256，hash对象是原始stdout/stderr字节，不是JSON或换行规范化文本；解析UTF-8 strict，异常原输出/timeout部分原字节hex保留；baseline/变更/rollback仍保留完整输出 |
| UFW获准修订 | tokens精确allow,in,on,iface,from,DC,to,SG,port,9000,proto,tcp匹配show added；before/after原输出JSON留存；delete不附comment，仍验证comment消失和user.rules原SHA |

工具格式依据（主源，静态参考；上机前仍须实际匹配）：

- [systemd官方v256 unit源码文档](https://github.com/systemd/systemd/blob/v256/man/systemd.unit.xml)：BindsTo与After依赖；本实现对guard禁RemainAfterExit以免退出仍active。
- [systemd官方v256 service源码文档](https://github.com/systemd/systemd/blob/v256/man/systemd.service.xml)：RuntimeMaxSec、ExecStopPost、SERVICE_RESULT；超时不是成功。
- [Linux cgroup-v2官方文档](https://docs.kernel.org/admin-guide/cgroup-v2.html)：flat cpu.stat、memory.events、cgroup membership；CPU自身throttle不能排除祖先slice瓶颈。
- [Linux PSI官方文档](https://docs.kernel.org/accounting/psi.html)：some/full及avg字段；本代码检查字段存在。
- [Debian UFW手册](https://manpages.debian.org/bookworm/ufw/ufw.8.en.html)：完整规则语法/comment/delete原规则；不使用全局allow routed/数字删除猜测。
- [BIRD官方remote control](https://bird.network.cz/doc/bird-4.html)：show protocols及all，只读状态观察；生产实例的实际行格式需人工基线。

A checker将上述Go接口字符串、常量、关键解析及资源/身份/rollback顺序逐项核对并记录证据，数量不替代这些语义。Python语法/行为没有运行验证；依赖死锁、瞬时bind和systemd格式须下一执行许可后的隔离审阅/测试，当前STOP。

