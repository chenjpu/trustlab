# 证据格式与复核语义

本文说明 `manifest.json` 的字段、哈希链，以及 `trustlab verify` 到底能证明什么、不能证明什么。

## 1. 顶层结构

```json
{
  "schema": 2,
  "tool": { "name": "trustlab", "version": "0.1.0" },
  "spec": "specs/connectnats-go.json",
  "spec_sha256": "…",
  "generated_at": "2026-12-03T07:32:26Z",
  "duration_ms": 214523,
  "subject": { "…": "…" },
  "support_files": [ { "path": "../scripts/cluster-gate.sh", "sha256": "…" } ],
  "probes": [ { "…": "…" } ],
  "gates": [ { "…": "…" } ],
  "mutations": [ { "…": "…" } ],
  "claims": [ { "…": "…" } ],
  "limitations": [ "…" ],
  "mutation_policy": { "max_escape_rate": 0, "min_valid_mutants": 16, "known_survivors": [ { "id": "…", "reason": "…" } ] },
  "survivors": [ { "id": "…", "claim": "…", "registered": true, "reason": "…" } ],
  "policy_violations": [ "…" ],
  "summary": { "…": "…" },
  "verdict": "pass"
}
```

| 字段 | 含义 |
|---|---|
| `schema` | manifest 格式版本；当前运行写 `2`，`verify` 仍接受旧 `1`（不含逃逸字段） |
| `tool` | 生成者与版本 |
| `spec` / `spec_sha256` | 规格路径（相对工作目录，跨卷时才是绝对路径）与内容摘要 |
| `generated_at` | 运行开始的 UTC 时间 |
| `subject` | 被验收的树：目录（相对工作目录）、commit、分支、dirty、文件数、字节数、源码锚点 |
| `support_files` | 门禁脚本等支撑文件的声明路径与内容摘要 |
| `probes` | 环境事实（工具版本），不参与判定 |
| `gates` | 每条门禁的执行记录 |
| `mutations` | 每个变异的执行记录 |
| `claims` | 每条主张及其证据 ID、状态 |
| `limitations` | 规格声明的未验证边界 |
| `mutation_policy` | 规格声明的逃逸预算，未声明时缺省 |
| `survivors` | 每个存活变异是否在登记表中，以及登记理由 |
| `policy_violations` | 不体现在单条主张状态上的失败原因（逃逸率超预算、有效变异低于下限、未登记存活） |
| `summary` | 计数与逃逸率 |
| `verdict` | `pass` / `fail` / `partial` |

`probes` 与门禁走同一个 runner、同一份 `runner.env`，因此 probe 记录的是门禁实际会调用的那个工具，而不是操作者 shell 里的版本。两者不一致时，应先怀疑命令传递方式，而不是直接相信其中一条。

## 2. 源码锚点

`subject.sha256` 的计算：

1. 若目录是 Git 仓库，取 `git ls-files -z` 的跟踪文件列表；否则遍历目录，跳过 `.git`、`.idea`、`node_modules`。
2. 对每个文件，按路径排序（Git 列表本身有序；遍历列表显式排序），计算其内容的 SHA-256。
3. 外层哈希依次写入：`相对路径 \0 字节数 \0 文件摘要 \0`。
4. 删除的跟踪文件写入固定标记 `missing`，使锚点仍会变化。

它覆盖的是**工作区实际字节**，不是 Git blob。这样做的原因是：构建和测试读的是工作区。`subject.dirty` 与 `dirty_paths` 单独记录，避免把未提交状态误当成发布状态。

`subject.commit` 为空表示目录不是 Git 仓库；此时锚点仍然有效，但无法从某个提交复现，报告会标记为 dirty。

### 2.1 规格锚点与支撑文件

复杂的门禁编排通常写成脚本。规格用 `support_files` 列出这些脚本（路径相对规格文件），`spec_sha256` 的算法是：

1. 先取规格文件原始字节的 SHA-256。
2. 若没有支撑文件，结果就是该值（与旧版证据兼容）。
3. 否则按路径排序，对每个文件依次计算
   `SHA-256(前一层摘要 || 0x00 || 路径 || 0x00 || 文件摘要 || 0x00)`。

支撑文件的内容因此也是“规格”的一部分：改脚本而不重跑证据，`verify` 会报 `spec anchor changed`。manifest 的 `support_files` 记录每个路径与摘要，便于人工复核；`verify` 还会核对这张表与当前规格展开结果一致。

## 3. 门禁记录

```json
{
  "id": "test-race",
  "claim": "C2",
  "command": "go test -race -count=1 -timeout=20m ./...",
  "exit_code": 0,
  "passed": true,
  "duration_ms": 13210,
  "log": "logs/gate-test-race.log",
  "log_sha256": "…",
  "output_tail": "…"
}
```

- `passed` 由 `expect` 计算：退出码、stdout 是否为空、stdout/stderr/合并输出是否包含指定文本。
- `failures` 在失败时列出每一条不满足的期望。
- `observe: true` 的记录不计入主张；它只提供数字（例如基准），失败也不会让 `verdict` 变为 `fail`，但会在报告里显示。

## 4. 变异记录

```json
{
  "id": "stream-abort-guard",
  "claim": "C3",
  "file": "server_stream.go",
  "status": "killed",
  "reason": "tests failed with the mutation in place",
  "test": "go test -race -count=1 -run '^TestShutdownKeepsEstablishedStreamReason$' .",
  "baseline": "passed",
  "exit_code": 1,
  "log": "logs/mutation-stream-abort-guard.log",
  "log_sha256": "…"
}
```

状态：

| 状态 | 判定 |
|---|---|
| `killed` | 变异后测试非零退出，且不是编译/启动失败 |
| `survived` | 变异后测试通过，证据有洞 |
| `invalid` | 基线失败、目标不唯一、变异不编译、超时或启动失败 |

只有 `killed` 支持主张。`invalid` 不能算“杀死”，也不能被忽略：它会让主张失败，并提示规格本身需要修。

基线在每个测试命令第一次出现时运行一次，结果缓存；同一命令的多个变异共用同一基线。

## 5. 主张记录与判定

```json
{
  "id": "C3",
  "statement": "已建立的终止原因不被 Shutdown 覆盖…",
  "status": "pass",
  "gates": ["termination"],
  "mutations": ["stream-abort-guard", "unary-abort-guard"],
  "tests": ["TestShutdownKeepsEstablishedStreamReason"]
}
```

判定顺序：

1. 没有绑定证据 → `unverified`。
2. 任一非观察门禁失败，或任一变异是 `invalid`，或是未登记的 `survived` → `fail`。
3. 跳过了变异，而该主张在规格里声明了变异 → `incomplete`。
4. 否则 → `pass`。

`verdict`：

- 所有主张 `pass`，逃逸率不超过 `mutation_policy.max_escape_rate`，有效变异数不低于 `min_valid_mutants`，且没有未登记存活 → `pass`。
- 跳过了变异 → `partial`（即使门禁全绿）。
- 其他任何情况 → `fail`。

## 5.1 逃逸率

```json
{
  "mutations": 18,
  "mutations_killed": 18,
  "mutations_survived": 0,
  "mutations_invalid": 0,
  "mutations_valid": 18,
  "escape_rate": 0,
  "escape_budget": 0,
  "known_survivors": 0
}
```

- 分母是 `killed + survived`；`invalid` 不计入，因为它既没证明测试能失败，也没证明测试不能失败。
- `escape_rate = survived / valid`，没有有效变异时为 0。
- 登记在 `mutation_policy.known_survivors` 的存活者只免除“未登记”这一条，仍然计入逃逸率：要容忍它，必须同时把 `max_escape_rate` 调到不低于实际比率。
- `min_valid_mutants` 防止用删变异的方式把比率做低。
- `trustlab score -dir evidence -max-rate 0.05` 打印历次逃逸率，并在最新一轮超限时返回非零，用于 CI 回归检查。

`partial` 永远不能当验收用。这是刻意的：跳过反例就等于放弃“测试能失败”的证据。

## 6. 哈希链与 `verify`

`verify` 做以下检查：

1. 解析 manifest，检查 `schema == 1`。
2. 用当前规格重新计算 `spec_sha256`（含 `support_files` 的摘要链），并核对 manifest 的支撑文件表，与 manifest 比对。
3. 用规格里的 `module_dir` 重新计算源码锚点与 commit，与 manifest 比对。
4. 要求 manifest 的 `verdict == "pass"`，且每条 claim 都是 `pass`。
5. 逐条读取 `gate.log` / `mutation.log`，重新计算 SHA-256，与记录比对。
6. 重新检查每条门禁记录确实通过、每个变异确实为 `killed`，并核对 manifest 中的门禁、变异、主张数量与规格一致，防止只改主张表或删掉失败记录。
7. 任一项不符即返回非零，并列出具体问题。

因此，以下变化都会让证据失效：

- 改了源码但没重新跑证据。
- 改了规格（命令、期望、变异、主张）或 `support_files` 里的脚本但没重新跑。
- 手工编辑了日志或 manifest 里的日志摘要。
- 换到了不同的提交。

## 7. 威胁模型

`verify` 能发现：

- 无意的漂移：代码、规格、支撑脚本、日志与 manifest 不一致。
- 低成本的篡改：改了文件却忘了更新摘要。
- 把旧证据套在新提交上。

`verify` 不能发现：

- 有权限同时重写 manifest 与全部日志、并重新计算摘要的人。哈希不是签名。
- 规格本身漏掉的关键主张（例如只验证了 happy path）。
- 测试环境的系统性错误（例如进程内 broker 与真实集群行为不同）。
- 依赖漏洞数据库未收录的漏洞。
- 构建链、镜像、运行时配置的问题。
- **工具自身**：manifest 不锚定 `trustlab` 的源码或二进制。若生成者使用的工具被篡改，报告仍可能自洽。
- 命令超时会结束启动器；在 WSL 下，Linux 子进程可能继续运行到它自身的超时，期间产生的外部副作用不受证据控制。

要补上这些，需要：签名提交与签名 tag、可复现构建、SBOM、独立环境复跑、外部审计，以及人类对主张完整性的判断。

## 8. 如何不信任工具地读一份 manifest

即使不运行 `trustlab`，也可以人工复核：

1. 看 `subject.commit` 与 `subject.sha256`，确认对应哪棵树。
2. 看每条 claim 的 `statement` 是否真的被 `gates` / `mutations` 覆盖。
3. 看每个 `mutation.status` 是否为 `killed`，以及 `test` 命令是否针对该主张。
4. 看 `limitations` 是否诚实，是否遗漏明显边界。
5. 看 `verdict` 是否为 `pass`；`partial` 与 `fail` 直接拒绝。
6. 抽查日志：命令、退出码、失败信息是否与 manifest 一致。

这也是报告与 manifest 分开呈现的原因：报告给人快速判断，manifest 给机器复核，两者由同一份数据生成。
