# A交付：SG batch/guard与双机公开fixture
审阅者Linux实测回执：REVIEWER_REPORTED_LINUX_TEST。此前A三个Python文件编译PASS；64MiB fixture SHA256=4926336c9b04cfb2123acf02fff6d5f3156896b19c2f031ee63ed3627d26f92b，与独立OpenSSL一致。该值是同recipe期望值，不是本轮独立验证；本次UFW/log修订未执行Python。Go二进制DC包四项SHA由用户手动核对一致，标USER_VERIFIED，不据此声称本轮运行通过。
仅代码审阅交付；本轮未执行Python/Bash/systemd/openssl/UFW/BIRD命令，也未连接服务器。文件属于仓库外formal-linux-stage2-manual-review，不替换既有smoke。先A后B；生成plan/多行loop下一轮。

入口：fixture64.py（DC和SG同recipe，各自生成）；sg_batch.py start/stop。guard/finalize为systemd内部入口，不能手动脱离本批unit执行。common.py仅标准库辅助。profile.TBD.json所有资源、时限、护栏、审批/clock字段null，**不可运行**；正式/pilot参数缺失failclosed。不提供实际数值或新长期凭据。

未来经执行许可后，操作员提供绝对无空白、无symlink且文件owner为调用者的路径；root手动调用，没有sudo/SSH自动化。现存二进制SHA必须匹配冻结91402 Linux amd64/v1产物；SG不编译，既有SMOKE_ONLY build-info保持原样，不能冒充已批准formal来源。本轮未赋予执行许可。

fixture64.py参数：--host DC或SG、--out-dir 新0700目录、--profile 已审profile。它先建立显式资源保护的transient fixture unit，再由内部--worker-unit入口验证unit/cgroup/typed限额执行64MiB公开AES256CTR；直接输入worker参数也必须通过当前活unit身份和typed资源核对。保留零输入、source、公开recipe/样本、SHA、OpenSSL版本、计数/限流和完整commands日志。

sg_batch.py start参数：--batch-dir 新目录、--profile、--fixture-receipt SG fixture.json、--sender 冻结二进制、--lifetime-seconds 显式1..14400、--ufw-reviewed-rules-sha256 当前人工审阅后的/etc/ufw/user.rules SHA、--ufw-source-restriction-reviewed。这个人工布尔回执承诺所有app/range/其他规则已审无公网9000宽泛放行；代码另外拒绝明确9000非DC allow，不把简单grep当完整防火墙证明。不自动调整其他规则。

SGguard具有root行政控制权限以启动本批transient unit及精确UFW回滚；Sender能力集为空/只读系统。guard不添加ProtectSystem=strict，因为其ExecStopPost需要/etc/ufw的精确规则回滚，此权限边界必须在代码审阅中明确。BindsTo+After、guard RemainAfterExit=no、两个独立RuntimeMax、Restart=no提供死亡/到期停止；SIGKILL无法执行Python finally时由systemd依赖停止Sender并执行finalizer，缺结束计数/日志仍为UNKNOWN，不伪造健康。

只批首提供batch-start.json及SHA；只批末提供整个batch证据目录和batch-end.json/SHA。操作员结束入口sg_batch.py stop --batch-dir先写本批请求，guard在Sender仍活时采集末计数再有序停止；有界等待失败才核实身份后硬停guard，由独立依赖停Sender，缺末计数记UNKNOWN。Sender自身RuntimeMax≤指定寿命，guard的created_monotonic截止更早；不自动续命、不重启BIRD、不扫杀进程。

证据至少：batch-config/profile/fixture、identity、batch-start/end、bird-start/end、commands/exceptions、guard.jsonl、guard-metrics.jsonl、异常guard-anomaly.json、guard-stop.txt(JSON)、guard-service.log、sender.log、Sender起止/throttle delta、UFW show-added原始输出与ownership/rollback。健康guard行仅UTC/BIRD整行/avg10/内存摘要，另存monotonic/CPU/OOM关键指标；重复readonly commands只argv/exit/raw-byte SHA。异常保留完整snapshot及最近各readonly完整stdout/stderr，不hash掉故障必要值。fsync保持；UFW删除不附comment，但仍核对删后comment不存在及规则SHA复原。全部0700/0600，保留不删。

A-SHA256SUMS覆盖A七个交付文件，A-static-review.json只记录静态检查及每条证据。PowerShell check-A.ps1只读Python/冻结源码与新设计，写此新目录内A清单/报告；不会调用Python/Bash、编译器或网络，不做运行语法/行为证明。Linux systemd/UFW/BIRD实际格式、依赖死亡、限额/监听、fixtureSHA以及保护负载均仍未运行核实。

