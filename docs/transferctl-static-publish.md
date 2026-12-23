# 发布真实运行的静态回放

这些步骤由操作者本人执行。本站没有后端，不连接正在运行的传输系统。只发布已经结束的记录，不发布当前采集目录。以下命令均为操作说明，本轮未执行远端操作或部署。

## 1. 在 DC 本地准备

先核对本轮分发包的 SHA 清单，把新 demo Python 文件及配套程序放入私有操作目录，保留旧版本。不要把私有操作目录放入 site。现有 hosts.json 中 r1 的 workdir 是场景根目录；其下应存在 scenario-runs 和 scenario-records。每个场景必须具备完整事件、manifest、检查点及本机认证材料。认证材料始终留在原目录，仅供本机校验，不能复制到站点。

预期输出：操作者能在 DC 本地找到所选运行的准确场景 ID，且它们均已结束。下面的四场景清单仅是发布格式示例，不代表当前已发布站点的数据来源或场景数量。请选取本机已审阅的真实运行，按实际场景数量填写清单并替换示例 ID；可选的调试案例不必发布。

## 2. 按需选取场景（示例含可选调试案例）

在私有操作目录新建 publish-batch.json：

```json
{
  "schema": "capstone-publish-batch-v1",
  "scenarios": [
    {"id":"20261021T000001Z-11111111","title":"Normal","description":"All three Receivers verify the transferred file.","kind":"demo","order":0},
    {"id":"20261021T000002Z-22222222","title":"Malicious agent","description":"A corrupted upload is rejected and the agent is quarantined.","kind":"demo","order":1},
    {"id":"20261021T000003Z-33333333","title":"Receiver failure isolation","description":"The two healthy lanes verify after the third Receiver becomes unreachable.","kind":"demo","order":2},
    {"id":"20261021T000004Z-44444444","title":"Before the ledger budget fix","description":"A recorded storage limit reproduces matching failure boundaries.","kind":"debugging-case","order":3}
  ]
}
```

kind 只允许 demo 或 debugging-case。order 是叙事顺序：0 正常、1 恶意 agent、2 Receiver 故障、3 调试案例。列表按 order、场景 ID 稳定排序。标题和描述只填写经人工审阅的公开文字，不填写地址、账户或本机路径。

## 3. 在 DC 本地导出并扫描

在包含 deploy、docs、internal 的本轮完整源码目录中运行，下面配置文件均由操作者保存在当前私有操作目录；new-dist 指向已核对 SHA 的完整分发目录：

```sh
python3 deploy/demo/demo.py --hosts hosts.json --known-hosts known_hosts.demo --identity-public dedicated.pub --dist new-dist publish-replay --batch-file publish-batch.json --site site
```

此子命令只处理 DC 本机已保存的文件，不创建远程传输连接。它先逐个校验原始事件链与认证，再生成去敏感投影、派生链及导出声明。所选场景全部成功并且整个站点通过扫描后，才一次性生成或替换 site。任一场景失败都不会发布前面已处理的半批结果。

预期输出：终端 JSON 的 ok 为 true、deployed 为 false、scenarios 含所选场景的 ID，scan 的 exit_code 为 0、findings 为空、all_files_scanned 为 true。私有操作目录出现 publish-replay 开头的扫描回执。站点应包含 data/index.json、每个场景三个公开数据文件、config.json、404.html、静态页面和本地资源；本说明只保留在 docs，不复制到 site。

已有同 ID 场景会拒绝覆盖。更新时保留原审查包，在私有副本里明确移除待替换场景的数据目录及其列表项，再重新导出整批；下线时同时移除列表项和数据目录。不能只隐藏链接而遗留可直接访问的数据。

## 4. 配置公开链接并重建

site/config.json 的默认内容如下；两个空地址对应的链接不会显示：

```json
{"schema":"capstone-replay-site-config-v1","report_url":"","source_url":""}
```

作品集固定为 https://shenming.my。Report 和 Source 仅允许公开 HTTPS 文档地址，不允许附加登录信息、端口、查询参数或片段。填写后运行：

```sh
bash deploy/demo/build.sh static
```

预期输出：构建退出码为 0、全站扫描 findings 为空，PUBLICATION-SHA256SUMS 更新。新构建保留已审阅的 config.json。浏览器中逐个检查所选场景、计数、公开链接，以及实际包含的调试案例标签。

## 5. 扫描失败时

立即停止，不部署，不放宽扫描规则，也不要手动删改验证标签。保留原始扫描回执和旧站点。根据 findings 的 file、kind、line 回到私有源记录或公开标题、描述、链接处修正；不能直接编辑已签名的公开记录。重新导出到新的私有输出目录，并重新完成整站扫描。若是未知字段、身份信息或内容无法安全去除，先不发布该场景，交人工审阅。

## 6. 打包并传回操作者电脑

只打包 site，不打包它的父目录：

```sh
python3 -m zipfile -c replay-site.zip site
sha256sum replay-site.zip > replay-site.zip.sha256
cat replay-site.zip.sha256
```

预期输出：一个 ZIP 及其完整 SHA。操作者用自己的既有安全传输方式把这两个文件取回电脑，在本机复核 SHA 后解压。检查 ZIP 顶层为 site，且其中只有公开数据与静态资源，不包含原始场景或输出大文件。检查扫描回执保存在 ZIP 外，供审查核对。

## 7. 本机预览后自行发布

```sh
python3 -m http.server 8080 --bind localhost --directory site
```

浏览器打开本机端口并核对列表顺序与所选回放。普通预览服务器不解释 _headers，不能替代带等价响应头的 CSP 测试。原始 MAC 是导出时校验；浏览器校验去敏感派生链、snapshot 摘要和自签名声明。自签名不代表独立可信发布者身份。

通过审查后，由操作者自己的 Cloudflare 环境执行：

```sh
npx wrangler pages deploy site --project-name transfer-replay
```

预期输出：Wrangler 返回一个 Pages 部署地址。操作者随后在项目 Custom domains 中绑定 replay.shenming.my，待 HTTPS 生效后核对 CSP、所选场景、手机宽度及所有链接。更新和下线也要重建、扫描并发布完整 site；在后台核对旧部署与缓存的保留策略。本工具不登录 Cloudflare、不保存账号信息，也不执行这一步。
