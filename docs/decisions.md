# trustlab 决策记录

本文件记录 `trustlab` 自身的设计裁决，以及它与 `connectnats-go` 验收的关系。按时间倒序新增。

## 2026-12-04：逃逸率是预算，登记必须给理由

**背景**：只要有一个变异存活，`run` 就失败。这条规则在只有 6 个变异时可行，但把等价变异逼成两种坏选择：删掉变异（证据变薄）或伪造一个能杀死的变异（证据变假）。同时，“6/6 全部杀死”无法区分“测试强”与“变异少”。

**裁决**：在规格里增加可选的 `mutation_policy`：

- `max_escape_rate`（默认 0）：`survived / (killed + survived)` 的上限；`invalid` 不进分母。
- `min_valid_mutants`：有效变异数下限，防止靠删变异把比率做低。
- `known_survivors`：允许存活的变异 id 与理由。登记只免除“未登记”这一条，存活者仍计入逃逸率。

`manifest` schema 升到 2，`summary` 增加 `mutations_valid`、`escape_rate`、`escape_budget`、`known_survivors`，并单列 `survivors` 与 `policy_violations`。`verify` 只接受 schema 1 或 2；schema 2 会从记录重算逃逸率并与 `summary` 对比，改 summary 藏不住存活者。新增 `score` 命令打印历次趋势，可用 `-max-rate` 对最新一轮做 CI 回归。

**理由**：把“容忍多少”与“为什么容忍”分开成两个数字，二者都写进规格、随规格锚点冻结。零预算仍是默认值，旧规格行为不变。

**代价**：登记表可能被滥用为“永久白名单”。缓解是每条必须给理由、仍计入分子、且 `score` 让比率可见；真正的审计仍要读理由，工具不能替人裁决等价性。

## 2026-12-03：证据仓独立于被验收仓

**裁决**：`trustlab` 作为独立 Go module 放在工作区根目录，不嵌入 `connectnats-go`。

**理由**：验证工具与被验收对象分开，避免“生成者同时修改判卷规则”。`trustlab` 只依赖标准库，规格是纯 JSON；被验收仓不需要引入验证依赖，也不需要为验证工具改 CI。

**代价**：两个仓库需要一起维护；`sourcehash` 记录的是被验收仓的工作区字节，因此每次改代码都要重跑证据。

## 2026-12-03：主张 → 门禁 → 变异 → 锚点

**裁决**：一条主张只能由两类证据支持：门禁（命令成功）与变异（注入缺陷后测试失败）。没有绑定证据的主张是 `unverified`，不是“默认通过”。

**理由**：`go test` 全绿只证明断言被执行过，不证明断言能失败。变异是“测试能失败”的最低成本证据。

**边界**：变异是抽样，不是证明；规格本身漏掉的主张，工具无法发现。

## 2026-12-03：跳过变异只能得到 `partial`

**裁决**：`-skip-mutation` 的结果标记为 `partial`，即使所有门禁通过也不能作为验收。

**理由**：放弃反例就等于放弃“测试对缺陷敏感”的证据。允许把 `partial` 当通过，会立刻退化成“跑一下测试就算验收”。

## 2026-12-03：等价变异要替换，不能记成杀死

**事实**：`stream-finalize-guard` 变异（删除 `finalize` 的 `!s.endSent` 条件）存活。根因是 `publishRawLocked` 已有 `if s.endSent { return io.EOF }`，第二帧在外部不可观察，该变异与现状语义等价。

**裁决**：删掉等价变异，换成可观察的反例 `stream-finalize-protocol-override`（让 `finalize` 忽略已建立的协议错误），后者被 `protocol_error` 用例稳定杀死。

**理由**：把等价变异算作“杀死”会虚报测试强度；正确的处理是让变异对应一条真实可观察的缺陷。

## 2026-12-03：哈希是完整性锚点，不是签名

**裁决**：`manifest` 与日志的 SHA-256 只用于发现无意漂移与低成本篡改；不宣称作者身份或第三方独立复现。

**已知缺口**：manifest 不锚定 `trustlab` 自身的源码或二进制；有权限同时重写 manifest、日志与摘要的人仍可伪造一份自洽证据。要补上这一层，需要签名提交/签名 tag、可复现构建与独立环境复跑。

## 2026-12-03：`connectnats-go` 的验收口径

**已验收**：提交 `a14259f8b06187dcd120a25b88654603d7ae996b` 上，6 条主张、8 条绑定门禁、6 个变异全部通过。证据目录 `evidence/20261203T074431Z-a14259f8b061/`。

**未验证**：P16-H 的真实流量 dogfood、24 小时 soak、跨机器/网络分区、route/leaf、真实 RTT 下的终止交错。性能基准只作观察，不构成容量承诺。

**裁决**：在上述边界被接受之前，不把这次证据当作“生产就绪”证明；它可以支持 `v0.9.0` 的发布说明，但不能替代 P16-H。

## 2026-12-03：暂不冻结 1.0 规范

**裁决**：`v0.9.0` 可以先发，但第一版规范冻结留到 `1.0.0`；不兼容变更留到 `v2.x`。

**理由**：先把可执行证据与失败假设跑顺，再冻结接口，避免用 tag 掩盖尚未验证的边界。

## 2026-12-03：夜间补充规格，支撑脚本进规格锚点

**裁决**：新增 `specs/connectnats-go-nightly.json`，把本机可复现的近似条件变成绑定门禁：三节点真实 `nats-server` 集群、重复交错、限时 fuzz、两次独立副本构建、`tc netem` 延迟/丢包。默认规格 `connectnats-go.json` 保持不变。

**理由**：这些条件在同一台机器上就能制造，应该产出带源码锚点的证据，而不是只留在终端历史里；同时它们只能算单机近似，不能写成跨机器结论。

**支撑脚本**：门禁编排放在 `scripts/*.sh`，由规格的 `support_files` 列出。`spec_sha256` 改为“规格文件摘要 + 支撑文件摘要链”；没有支撑文件时仍等于规格文件本身的 SHA-256，因此旧证据依然能通过 `verify`。`verify` 还会核对 manifest 里的支撑文件表。改脚本而不重跑证据，会报 `spec anchor changed`。

**参数**：重复门禁为 4 个终止用例 × `-count=10` × `-cpu=1,2`，要求恰好 80 次通过；fuzz 为 `FuzzParseFrame` 300s + `FuzzDecodeEndStream` 180s；netem 为 100ms ± 20ms 延迟、1% 丢包，排除 5000 次跨节点用例以免耗时失控；集群门禁用真实 `nats-server` 进程与 `max_subscriptions: 64`，并在启动前核对二进制版本等于 `go.mod` 里的版本。

**为什么不用 Docker**：WSL 里的 Docker Desktop 端口转发返回 500，容器端口无法映射到 WSL 本机；真实进程与 `go.mod` 的测试依赖同版本，反而更贴近被测代码。

**边界**：仍是单机；netem 不是 WAN 或非对称分区；fuzz 与重复是采样；可复现构建没有更换工具链；本规格不重复 C1/C2/C6，发布验收要求两个规格都通过；24 小时 soak、生产 dogfood、第三方复跑仍未覆盖。

## 2026-12-03：10 分钟 soak 通过，但不进夜间门禁

**事实**：在 `a14259f` 上以 `CONNECTNATS_SOAK_DURATION=10m` 运行 `go test -race -run '^TestSoak$'`，594.5 秒完成 2,206,160 次操作；测试日志记录 heap 2MiB → 2MiB、goroutines 30 → 30（清理后 20），退出码 0。

**裁决**：把这次结果当作“短时无快速泄漏”的观察，不加入 `connectnats-go-nightly.json`；24 小时结论仍交给定时任务或独立长跑。

**理由**：soak 的成本随时长线性增长，塞进每次夜间重跑会显著抬高验证成本；10 分钟只能排除快速增长的堆与 goroutine，不能证明长时间稳定或没有低频泄漏。

## 2026-12-03：WSL 必须用 `--exec`，否则 probe 会说谎

**事实**：夜间证据里 `cluster` 门禁日志显示 `nats-server: v2.15.3`，同一份 manifest 的 `nats-server` probe 却记录 `not-installed`。逐层排查发现 `wsl.exe -d Ubuntu -- bash -lc "<script>"` 在 `--` 之后仍会先经过发行版的默认 shell；这层 shell 在规格环境尚未 `export` 时就展开了脚本里的 `$TRUSTLAB_NATS_SERVER`（以及 `$$`、`${VAR:-default}`），bash 收到的脚本里变量已经是空串。`env`/`declare -p` 能看到变量，是因为它们不含 `$` 引用，所以只有“引用变量”的命令会静默拿到空值。

**裁决**：WSL runner 改为 `wsl.exe -d <distro> --exec bash -lc <script>`；新增回归测试 `TestWSLRunnerKeepsVariablesForTheScript`，断言脚本内 `$VAR` 取到规格 `env` 的值。

**理由**：`--exec` 把 argv 直接交给 bash，展开只发生在脚本自己 `export` 之后。证据工具最不能接受的就是“看起来跑过、值却是空的”——它比直接失败更难发现。门禁之所以没暴露这个问题，是因为它们调用的是脚本文件，`$` 引用不在被外层展开的那段文本里。

**复核**：修复后 `verify` 通过；probe 记录为 `nats-server: v2.15.3`，与门禁日志一致。

**边界**：这只解决 argv 传递；如果命令自身依赖交互式 shell 的别名或函数，仍不保证与手工执行完全一致。
## 2026-12-03：netem 下 503 是兴趣传播窗口，不是库缺陷

**事实**：修复 WSL 传递方式后重跑夜间规格，`netem` 门禁里 `TestClusterPoolLowSubscriptionLimit` 失败：`CallUnary: unavailable: NATS status 503`。同一次运行中 `TestClusterEndpoints` 与 `TestClusterPoolFootprintAcrossNodes` 通过。

**排查**：
- 100ms±20ms 延迟、**0% 丢包**下连跑 3 次，3/3 通过；1% 丢包下连跑 5 次，5/5 通过。说明不是丢包必然导致，也不是稳定复现。
- 用原生 `nats.go` 在同样 netem 下做对照实验（不涉及本库）：B 节点订阅、A 节点立刻请求，20 次里 `wait=0` 有 1 次 `no responders`，等待 20ms/50ms/100ms/200ms 后均为 0/20。
- 结论：新 subject 的订阅兴趣跨 route 传播需要一个 RTT；在这之前发布会被 nats-server 立即回 `503`，客户端映射为 `Unavailable`。本库文档已定义该映射，并把重试决策留给调用方。

**裁决**：`netem` 门禁的硬断言收窄为“集群收敛 + 端点可达”；两个池化用例改为观察项，只容忍 `NATS status 503`，其他失败仍然报错。主张 N5 与 `limitations` 同步改写，不再声称“挂载后 200 并发在丢包下全部成功”。

**理由**：那条性质不是 NATS 保证的东西，把它写成门禁会产生随机红绿，红的时候还无法区分“环境窗口”与“真实缺陷”。宁可把主张缩小到能稳定判定的部分，也不要用重试把它抹平。

**代价**：夜间规格因此不再覆盖“跨节点 RPC 在丢包下”的行为。要恢复这条证据，需要被测仓的用例在挂载后显式等待兴趣传播（例如先做一次握手调用或轮询到首个成功），这属于改 `connectnats-go`，需要单独裁决。

**复核**：收窄后门禁本地跑通，输出 `TestClusterPoolFootprintAcrossNodes=pass`、`TestClusterPoolLowSubscriptionLimit=pass`、`netem-gate=ok`。
## 2026-12-03：测试里的 git 必须显式关闭签名

**事实**：Windows 上 `go test ./...` 在 `internal/sourcehash` 卡满 600s 后超时；栈显示卡在测试辅助函数执行的 `git commit`。本机全局配置 `commit.gpgsign=true`，临时仓库提交要拉起 gpg，在非交互测试里等 passphrase。

**裁决**：测试的 git 辅助函数显式传 `-c commit.gpgsign=false -c tag.gpgsign=false`。

**理由**：证据工具的测试不能依赖操作者的 git 配置。否则同一棵树在“gpg 已解锁”和“需要输入密码”两种状态下结果不同，后者还会挂死而不是失败。

**边界**：仓库自身的签名提交不受影响，这里只关掉一次性临时仓库的签名。
## 2026-12-03：不发布 `v0.9.0` tag 与 Release

**事实**：默认规格与夜间规格都通过，`connectnats-go` 停在 `a14259f`、工作区干净；仓库尚无社区反馈。

**裁决**：本次不打 `v0.9.0` tag，也不创建 Release。证据与规格保留，随时可以重跑后发布。

**理由**：预览版的价值是换取反馈；没有反馈时发 tag，只是把仍标注为“未验证”的边界（跨机器 WAN、真实网络分区、24 小时 soak）变成对外承诺，而 tag 推送后撤回成本远高于推迟。发布的前提应当是有人实际用过并提出了问题，而不是证据链刚好是绿的。

**代价**：GitHub 上看不到版本标记，外部使用者只能按 commit 引用；需要说明“可用但未发布”。

**复核条件**：出现真实使用者反馈，或补上跨机器/分区证据后，再重新裁决是否发布。

## 2026-12-03：把兴趣传播前的等待放回被测用例

**事实**：上一条裁决把 netem 门禁收窄为“集群收敛 + 端点可达”，两个池化用例降为观察。代价是夜间规格不再覆盖“丢包/高 RTT 下的并发 RPC”，而这正是只有 netem 才能暴露的一类缺陷（定时器按 loopback 假设写死、流控在高 RTT 下退化、重试/去重有洞）。

**改法**：在 `connectnats-go` 的用例里加有界就绪探测。挂载后先重试一次调用，直到它真正到达服务（最多 10s，只重试 `Unavailable`）；然后发起不做重试的 200/512 并发突发。阻塞型 handler 把就绪那一次调用算进在飞数，订阅足迹断言不变。`TestClusterPoolCrossNodeUnary` 也加了同样的探测，避免 5000 次用例在 loopback 上偶发同样的窗口。

**裁决**：netem 门禁恢复为硬断言，覆盖 `TestClusterEndpoints`、`TestClusterPoolLowSubscriptionLimit`、`TestClusterPoolFootprintAcrossNodes`；N5 主张改为“服务可达后的并发突发全部完成且订阅足迹不变”。首个发布仍不保证成功，这条留在 limitations。

**理由**：重试只能用在建立前置条件上，不能用在被断言的动作上。把两者混在一起才会产生随机红绿；分开之后，就绪探测超时意味着“服务不可达”，突发里出现 503 意味着真实缺陷。

**验证**：同一条 netem（100ms±20ms、1% 丢包）连跑 10 次全过；就绪耗时 0.55–1.08s（约 3–5 个 RTT）。`connectnats-go` 提交 `253b63f`，`%G? = G`。

**代价**：`connectnats-go` 源码锚点改变，`a14259f` 的两份证据失效，需要整轮重跑。