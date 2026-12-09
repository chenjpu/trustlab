# trustlab

用可执行证据验收软件主张，而不是用“测试全绿”或作者的口头保证。

`trustlab` 把一条可证伪的主张（claim）绑定到两类证据：**门禁**（命令必须成功）和**变异**（把已知缺陷注入代码后，测试必须失败）。每次运行产生一份带源码锚点、规格锚点、日志摘要的 manifest，以及一份给人读的报告。`verify` 在事后重新计算锚点，证明证据描述的就是当前这棵树。

它不是测试框架，不替代 `go test`、`-race`、`golangci-lint` 或 `govulncheck`；它负责把这些结果组织成一条可复核的证据链。

## 快速开始

```bash
go build -o trustlab ./cmd/trustlab

# 1. 先确认变异目标仍然只匹配一处（不执行测试）
./trustlab check -spec specs/connectnats-go.json

# 2. 跑门禁 + 变异，写证据
./trustlab run -spec specs/connectnats-go.json -out evidence

# 2b. 补充证据（单机三节点、重复交错、fuzz、可复现构建、netem）
./trustlab run -spec specs/connectnats-go-nightly.json -out evidence

# 3. 事后复核：源码锚点、规格锚点、每条日志的 SHA-256
./trustlab verify -manifest evidence/<run>/manifest.json -spec specs/connectnats-go.json

# 4. 逃逸率趋势（可选：-max-rate 让最新一轮超限时返回非零）
./trustlab score -dir evidence -max-rate 0
```

`run` 只有在**每一条主张都有新鲜且通过的证据**时才返回 0。任何失败、未验证、跳过变异，都会返回非 0，并在报告里写明原因。

## 证据模型

```
claim（一句可证伪的话）
  ├── gate（命令 + 期望：退出码 / 空输出 / 包含文本）
  └── mutation（一处精确替换 + 一个必须失败的测试命令）
        └── baseline（未变异时必须通过，否则该变异无效）
```

一次运行产生：

```
evidence/<UTC 时间>-<commit>[-dirty]/
├── manifest.json     # 机器可读：源码锚点、规格锚点、门禁、变异、主张、结论
├── report.md         # 人读：主张表、门禁表、变异表、未验证边界
└── logs/
    ├── gate-<id>.log
    └── mutation-<id>.log
```

manifest 不记录“我相信通过了”，只记录命令、退出码、耗时、输出摘要和日志摘要。判定规则在 `internal/evidence` 里，报告只是同一份数据的渲染。

manifest 里的 `spec` 与 `subject.dir` 是相对当前工作目录的路径（正斜杠），只有跨卷时才保留绝对路径：证据要能公开，不该把本机目录结构写进去。日志正文是命令的原文，里面可能有测试栈帧打印的临时目录。

## 规格

一个规格（`specs/*.json`）是纯数据，没有插件、没有条件分支：

```json
{
  "schema": 1,
  "name": "example",
  "module_dir": "../example",
  "runner": { "kind": "wsl", "distro": "Ubuntu", "env": { "CGO_ENABLED": "1" } },
  "support_files": ["../scripts/cluster-gate.sh"],
  "gates": [
    {
      "id": "test-race",
      "claim": "C2",
      "command": "go test -race -count=1 ./...",
      "expect": { "exit_code": 0 }
    }
  ],
  "mutations": [
    {
      "id": "drop-guard",
      "claim": "C3",
      "file": "server.go",
      "find": "if !ok {\n\treturn err\n}\n",
      "replace": "",
      "test": "go test -run '^TestGuard$' .",
      "description": "删除错误检查"
    }
  ],
  "claims": [
    { "id": "C2", "statement": "全量 -race 测试通过。" },
    { "id": "C3", "statement": "错误检查存在且被测到。" }
  ],
  "mutation_policy": {
    "max_escape_rate": 0,
    "min_valid_mutants": 1,
    "known_survivors": [
      { "id": "drop-guard", "reason": "等价变异：该分支不可达" }
    ]
  },
  "limitations": ["只在单机验证。"]
}
```

字段规则：

- 每条主张至少有一个非 `observe` 的门禁或一个变异，否则 `check`/`run` 直接拒绝。
- `observe: true` 的门禁只记录数字，不参与主张判定（例如性能基准）。
- `expect.output_excludes` 列出合并输出里不得出现的子串，命中即失败。**除「无过滤的整模块运行」之外的所有门禁**（含脚本门禁）必须同时禁止 `no tests to run`、`no test files`、`no fuzz tests to fuzz`，否则 `check` 拒绝规格：`go test` 在 `-run` 或 `-fuzz` 匹配空集合时仍以退出码 0 结束（fuzz 还会打印 `PASS`），只断言退出码或 `PASS` 的门禁会变成绿色空操作。规则覆盖脚本门禁，因为 trustlab 看不到脚本里选了什么；脚本本身也要数通过数（`scripts/*-gate.sh`）。豁免只给不带 `-run`/`-fuzz` 的 `./...`：整模块运行本来就会为没有测试的包打印 `? pkg [no test files]`、为只有 `TestMain` 的包打印 `[no tests to run]`，但叠上过滤后仍可能一个都不匹配。代价是整模块门禁无法单独证明「确实跑了测试」，这一点由按名选测的门禁和变异证据承担。变异测试不需要这条——没被杀死就是逃逸，本身就是失败。
- 复杂编排可以放进 `support_files` 列出的脚本；这些脚本的内容会计入规格锚点，改脚本等于改规格，`verify` 会失败。
- `support_files` 路径相对规格文件解析，必须是普通文件；`verify` 会逐项核对 manifest 记录的路径与摘要。
- 变异必须恰好匹配一处；`find == replace` 被拒绝；CRLF 文件会自动按行尾翻译后匹配。
- 变异先跑基线；基线不通过时结果为 `invalid`，不算“杀死”。
- `mutation_policy` 可选：`max_escape_rate` 是存活率上限（默认 0），`min_valid_mutants` 防止删变异做低比率，`known_survivors` 必须给每个例外写理由。登记的存活者仍然计入逃逸率，登记只是免除“未登记”这一条。下限跟着变异数一起改：新增变异要抬下限，删变异会让门禁失败，这是有意的。
- `runner.kind` 为 `local` 或 `wsl`；WSL 只把本地盘符映射到 `/mnt/<drive>`。
- `runner.env` 的值可以写 `${NAME}`，加载时从进程环境展开：仓库里只写变量名，本机的模块缓存路径不进入规格文本。整条值只由未定义的引用组成时，该条目被丢弃，而不是写成空串去覆盖工具默认值；`$NAME` 这种裸引用不展开，避免碰 `$ORIGIN` 一类的字面量。规格锚点记录的是引用本身，展开后的机器路径不进入锚点——它只决定依赖从哪里读，不改变跑什么。
- 命令里可以引用 `runner.env` 的变量，但只有 WSL 用 `--exec` 进入才能保证值不丢（见下）。
- WSL 的命令经 `wsl.exe --exec bash -lc` 执行，脚本先 `export` 规格环境再运行命令。不要改回 `--`：那会让发行版默认 shell 先展开一遍 `$VAR`，此时环境还没导出，probe 会把已安装的工具记成缺失。

## 判定语义

| 主张状态 | 含义 |
|---|---|
| `pass` | 所有相关门禁通过，所有相关变异被杀死 |
| `fail` | 有门禁失败、变异无效、未登记存活，或逃逸率/有效变异数越过 `mutation_policy` |
| `unverified` | 没有任何绑定证据 |
| `incomplete` | 跳过了变异，证据链不完整 |

manifest 只有 `pass` 是验收；`partial` 和 `fail` 都不是。`mutation_policy` 的逃逸预算是上限，不是“平均分足够高就算过”：未登记的存活者永远失败，预算内的存活者也必须逐条写明理由。

## 变异逃逸率

逃逸率 = `survived / (killed + survived)`；`invalid` 不进分母。每次运行的 manifest 都带 `summary.escape_rate` 与 `summary.escape_budget`，报告里单列一节，存活者逐条列出“是否登记 + 理由”。

`score` 只读 manifest，不重跑命令，适合 CI 汇总：

```bash
./trustlab score -dir evidence            # 历次运行的趋势表
./trustlab score -dir evidence -max-rate 0 # 最新一轮有未容忍逃逸即失败
```

为什么不是单纯的“存活即失败”：等价变异与不可达分支真实存在，一味要求 0 存活会逼人删变异。机制给的是三个口子——显式预算、带理由的登记表、有效变异下限——三个都写在规格里，随规格锚点一起被 `verify` 冻结。`verify` 还会从记录重算逃逸率，改 manifest 的 `summary` 不能把存活者藏起来。

## 本仓库的首个案例

`specs/connectnats-go.json` 对 `connectnats-go` 的提交 `a14259f` 生成了一次完整验收：

- 6 条主张：静态卫生、`-race` 与资源泄漏、终止原因先到先得、线协议严格性、安全边界、依赖漏洞。
- 8 条绑定门禁 + 1 条性能观察。
- 6 个变异全部被杀死，覆盖帧/一元终止交错与两种协议版本检查。
- 结果见 [`evidence/20261203T074431Z-a14259f8b061/report.md`](evidence/20261203T074431Z-a14259f8b061/report.md)。

报告同时列出未验证边界：跨机器网络分区、route/leaf、真实集群交错未覆盖；变异是抽样而非穷举；性能只是观察；日志摘要不等于签名。

## 补充规格：单机近似能补到哪

`specs/connectnats-go-nightly.json` 把本机可以做到的近似条件也写成门禁：

- 三个真实 `nats-server` 进程在同一主机上组成 routes 集群，验证跨节点调用与 64 订阅上限。
- 终止用例在 `GOMAXPROCS=1,2` 与随机顺序下重复执行，门禁核对实际执行次数。
- 两个既有 fuzz target 各跑固定时长，崩溃会让门禁失败并留下 reproducer。
- 从两个独立工作树副本构建并比较二进制，验证 `-trimpath -buildvcs=false` 下的路径无关性。
- 在私有网络命名空间里用 `tc netem` 注入 100ms 延迟与 1% 丢包，断言集群仍收敛、端点可达，并且服务可达后的 200 并发与 512 路在飞调用全部完成、订阅足迹不变（见下）。

它仍然只是单机证据：netem 是模拟，不是跨主机 WAN 或非对称分区；重复与 fuzz 是采样；可复现构建没有更换工具链。发布验收要求两个规格都通过。

netem 下有一个已定位的边界：新 subject 的订阅兴趣跨 route 传播需要约一个 RTT，在这之前发布会收到 nats-server 的 `503`（本库映射为 `Unavailable`，是否重试由调用方决定）。用原生 `nats.go` 在同样条件下复现：`wait=0` 时 20 次里 1 次 503，等待 ≥20ms 后 0/20。因此夜间门禁不断言「挂载后立刻发布一定成功」；测试先在有限预算内重试一次就绪调用，等兴趣传播完成，再发起不做重试的并发突发。门禁断言的是突发本身，首个发布仍留在未验证边界。

短时 soak 目前作为人工前置检查：`CONNECTNATS_SOAK_DURATION=10m go test -race -run '^TestSoak$' .` 通过后才能进入长跑讨论；它没有写进夜间门禁，24 小时 soak 仍未覆盖。

## 方法论文档

- [`docs/methodology.md`](docs/methodology.md)：主张、证据强度、通用验收流程、反模式，以及 AI 协作与古法编程的共性。
- [`docs/evidence-schema.md`](docs/evidence-schema.md)：manifest 字段、哈希链、`verify` 算法与威胁模型。
- [`docs/decisions.md`](docs/decisions.md)：设计裁决、等价变异的处理、验收口径与未验证边界。

## 目录

```
cmd/trustlab/          CLI
internal/spec/         规格加载与校验
internal/execx/        local / WSL 命令执行
internal/gates/        门禁断言
internal/mutation/     一次性工作区、精确替换、变异判定
internal/sourcehash/   源码锚点
internal/evidence/     manifest、报告、日志摘要、verify
specs/                 被验收对象的规格
evidence/              已生成的证据
```
