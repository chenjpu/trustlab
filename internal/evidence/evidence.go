// Package evidence turns command results into a manifest and a human report.
// The manifest is the machine-readable record; the report is the same facts in
// a form a reviewer can read without running the tool.
package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/chenjpu/trustlab/internal/mutation"
	"github.com/chenjpu/trustlab/internal/sourcehash"
	"github.com/chenjpu/trustlab/internal/spec"
)

// Claim status values.
const (
	ClaimPass       = "pass"
	ClaimFail       = "fail"
	ClaimUnverified = "unverified"
	ClaimIncomplete = "incomplete"
)

// Verdict values.
const (
	VerdictPass    = "pass"
	VerdictFail    = "fail"
	VerdictPartial = "partial"
)

// ManifestSchema is the manifest format this binary writes. Schema 1 manifests
// predate the mutation escape budget and carry no escape summary.
const ManifestSchema = 2

// Manifest is the complete evidence record for one run.
type Manifest struct {
	Schema      int                `json:"schema"`
	Tool        Tool               `json:"tool"`
	Spec        string             `json:"spec"`
	SpecSHA256  string             `json:"spec_sha256"`
	GeneratedAt time.Time          `json:"generated_at"`
	DurationMS  int64              `json:"duration_ms"`
	Subject     Subject            `json:"subject"`
	Support     []spec.SupportFile `json:"support_files,omitempty"`
	Probes      []ProbeRecord      `json:"probes,omitempty"`
	Gates       []GateRecord       `json:"gates"`
	Mutations   []MutationRecord   `json:"mutations,omitempty"`
	Claims      []ClaimRecord      `json:"claims"`
	Limitations []string           `json:"limitations,omitempty"`

	// MutationPolicy is the budget this run was judged against, nil when the
	// specification declares none.
	MutationPolicy *spec.MutationPolicy `json:"mutation_policy,omitempty"`
	// Survivors records every mutant that survived, with the registry decision.
	Survivors []SurvivorRecord `json:"survivors,omitempty"`
	// PolicyViolations explains a failed verdict that is not visible as a failed
	// claim, such as an escape rate over budget.
	PolicyViolations []string `json:"policy_violations,omitempty"`

	Summary Summary `json:"summary"`
	Verdict string  `json:"verdict"`
}

// Tool identifies the producer of the manifest.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Subject identifies the exact tree the evidence describes.
type Subject struct {
	Dir          string   `json:"dir"`
	Commit       string   `json:"commit"`
	Branch       string   `json:"branch"`
	Dirty        bool     `json:"dirty"`
	DirtyPaths   []string `json:"dirty_paths,omitempty"`
	TrackedFiles int      `json:"tracked_files"`
	Bytes        int64    `json:"bytes"`
	SHA256       string   `json:"sha256"`
}

// ProbeRecord is an environment fact, not a pass/fail assertion.
type ProbeRecord struct {
	Name       string `json:"name"`
	Command    string `json:"command"`
	ExitCode   int    `json:"exit_code"`
	DurationMS int64  `json:"duration_ms"`
	OutputTail string `json:"output_tail,omitempty"`
}

// GateRecord is one executed gate.
type GateRecord struct {
	ID         string   `json:"id"`
	Claim      string   `json:"claim,omitempty"`
	Observe    bool     `json:"observe,omitempty"`
	Command    string   `json:"command"`
	ExitCode   int      `json:"exit_code"`
	Passed     bool     `json:"passed"`
	TimedOut   bool     `json:"timed_out,omitempty"`
	Failures   []string `json:"failures,omitempty"`
	DurationMS int64    `json:"duration_ms"`
	Log        string   `json:"log"`
	LogSHA256  string   `json:"log_sha256"`
	OutputTail string   `json:"output_tail,omitempty"`
}

// MutationRecord is one mutant attempt.
type MutationRecord struct {
	ID          string `json:"id"`
	Claim       string `json:"claim"`
	File        string `json:"file"`
	Description string `json:"description,omitempty"`
	Status      string `json:"status"`
	Reason      string `json:"reason"`
	Test        string `json:"test"`
	Baseline    string `json:"baseline"`
	ExitCode    int    `json:"exit_code"`
	DurationMS  int64  `json:"duration_ms"`
	Log         string `json:"log"`
	LogSHA256   string `json:"log_sha256"`
	OutputTail  string `json:"output_tail,omitempty"`
}

// ClaimRecord is one claim with the evidence that decided it.
type ClaimRecord struct {
	ID        string   `json:"id"`
	Statement string   `json:"statement"`
	Status    string   `json:"status"`
	Gates     []string `json:"gates,omitempty"`
	Mutations []string `json:"mutations,omitempty"`
	Tests     []string `json:"tests,omitempty"`
	Note      string   `json:"note,omitempty"`
}

// Summary counts the run.
type Summary struct {
	Claims           int `json:"claims"`
	ClaimsPassed     int `json:"claims_passed"`
	ClaimsFailed     int `json:"claims_failed"`
	ClaimsUnverified int `json:"claims_unverified"`
	ClaimsIncomplete int `json:"claims_incomplete"`
	Gates            int `json:"gates"`
	GatesPassed      int `json:"gates_passed"`
	Observations     int `json:"observations"`
	Observed         int `json:"observations_passed"`
	Mutations        int `json:"mutations"`
	MutationsKilled  int `json:"mutations_killed"`
	MutationsSurvive int `json:"mutations_survived"`
	MutationsInvalid int `json:"mutations_invalid"`
	// MutationsValid is killed + survived: the denominator of the escape rate.
	MutationsValid int `json:"mutations_valid"`
	// EscapeRate is survived / valid, or 0 when there is no valid mutant.
	EscapeRate float64 `json:"escape_rate"`
	// EscapeBudget is the policy limit the rate was compared against.
	EscapeBudget float64 `json:"escape_budget"`
	// KnownSurvivors counts the registered exceptions used by this run.
	KnownSurvivors int `json:"known_survivors,omitempty"`
}

// SurvivorRecord is one escaped mutant and its registry decision.
type SurvivorRecord struct {
	ID         string `json:"id"`
	Claim      string `json:"claim"`
	Registered bool   `json:"registered"`
	Reason     string `json:"reason,omitempty"`
}

// Input is everything Build needs.
type Input struct {
	Spec             *spec.Spec
	SpecPath         string
	SpecSHA256       string
	ToolVersion      string
	GeneratedAt      time.Time
	Duration         time.Duration
	Subject          sourcehash.Snapshot
	Support          []spec.SupportFile
	Probes           []ProbeRecord
	Gates            []GateRecord
	Mutations        []MutationRecord
	MutationsSkipped bool
}

// Build computes claim status and the verdict from the records.
func Build(in Input) *Manifest {
	manifest := &Manifest{
		Schema:      ManifestSchema,
		Tool:        Tool{Name: "trustlab", Version: in.ToolVersion},
		Spec:        in.SpecPath,
		SpecSHA256:  in.SpecSHA256,
		GeneratedAt: in.GeneratedAt.UTC(),
		DurationMS:  in.Duration.Milliseconds(),
		Subject: Subject{
			Dir:          in.Subject.Dir,
			Commit:       in.Subject.Commit,
			Branch:       in.Subject.Branch,
			Dirty:        in.Subject.Dirty,
			DirtyPaths:   in.Subject.DirtyPaths,
			TrackedFiles: in.Subject.TrackedFiles,
			Bytes:        in.Subject.Bytes,
			SHA256:       in.Subject.SHA256,
		},
		Support:     in.Support,
		Probes:      in.Probes,
		Gates:       in.Gates,
		Mutations:   in.Mutations,
		Limitations: in.Spec.Limitations,

		MutationPolicy: in.Spec.MutationPolicy,
	}

	plannedMutation := make(map[string]bool, len(in.Spec.Mutations))
	for _, m := range in.Spec.Mutations {
		plannedMutation[m.Claim] = true
	}

	for _, claim := range in.Spec.Claims {
		record := ClaimRecord{
			ID:        claim.ID,
			Statement: claim.Statement,
			Tests:     claim.Tests,
			Note:      claim.Note,
		}
		hasGate := false
		gateFailed := false
		for _, gate := range in.Gates {
			if gate.Claim != claim.ID || gate.Observe {
				continue
			}
			hasGate = true
			record.Gates = append(record.Gates, gate.ID)
			if !gate.Passed {
				gateFailed = true
			}
		}
		hasMutation := false
		mutationFailed := false
		for _, mutant := range in.Mutations {
			if mutant.Claim != claim.ID {
				continue
			}
			hasMutation = true
			record.Mutations = append(record.Mutations, mutant.ID)
			switch mutant.Status {
			case mutation.Killed:
			case mutation.Survived:
				if _, registered := in.Spec.SurvivesByDesign(mutant.ID); !registered {
					mutationFailed = true
				}
			default:
				mutationFailed = true
			}
		}
		if in.MutationsSkipped {
			for _, planned := range in.Spec.Mutations {
				if planned.Claim == claim.ID {
					hasMutation = true
					record.Mutations = append(record.Mutations, planned.ID)
				}
			}
		}

		switch {
		case !hasGate && !hasMutation:
			record.Status = ClaimUnverified
		case gateFailed || mutationFailed:
			record.Status = ClaimFail
		case in.MutationsSkipped && plannedMutation[claim.ID]:
			record.Status = ClaimIncomplete
		default:
			record.Status = ClaimPass
		}
		manifest.Claims = append(manifest.Claims, record)
	}

	for _, gate := range in.Gates {
		if gate.Observe {
			manifest.Summary.Observations++
			if gate.Passed {
				manifest.Summary.Observed++
			}
			continue
		}
		manifest.Summary.Gates++
		if gate.Passed {
			manifest.Summary.GatesPassed++
		}
	}
	for _, mutant := range in.Mutations {
		manifest.Summary.Mutations++
		switch mutant.Status {
		case mutation.Killed:
			manifest.Summary.MutationsKilled++
			manifest.Summary.MutationsValid++
		case mutation.Survived:
			manifest.Summary.MutationsSurvive++
			manifest.Summary.MutationsValid++
			reason, registered := in.Spec.SurvivesByDesign(mutant.ID)
			if registered {
				manifest.Summary.KnownSurvivors++
			}
			manifest.Survivors = append(manifest.Survivors, SurvivorRecord{
				ID:         mutant.ID,
				Claim:      mutant.Claim,
				Registered: registered,
				Reason:     reason,
			})
		default:
			manifest.Summary.MutationsInvalid++
		}
	}
	if manifest.Summary.MutationsValid > 0 {
		manifest.Summary.EscapeRate = float64(manifest.Summary.MutationsSurvive) / float64(manifest.Summary.MutationsValid)
	}
	manifest.Summary.Claims = len(manifest.Claims)
	for _, claim := range manifest.Claims {
		switch claim.Status {
		case ClaimPass:
			manifest.Summary.ClaimsPassed++
		case ClaimFail:
			manifest.Summary.ClaimsFailed++
		case ClaimUnverified:
			manifest.Summary.ClaimsUnverified++
		case ClaimIncomplete:
			manifest.Summary.ClaimsIncomplete++
		}
	}

	policy := in.Spec.Policy()
	manifest.Summary.EscapeBudget = policy.MaxEscapeRate
	if policy.MinValidMutants > 0 && manifest.Summary.MutationsValid < policy.MinValidMutants {
		manifest.PolicyViolations = append(manifest.PolicyViolations, fmt.Sprintf(
			"only %d valid mutant(s), the policy requires at least %d",
			manifest.Summary.MutationsValid, policy.MinValidMutants))
	}
	if manifest.Summary.EscapeRate > policy.MaxEscapeRate {
		manifest.PolicyViolations = append(manifest.PolicyViolations, fmt.Sprintf(
			"escape rate %.4f exceeds the budget %.4f (%d survived of %d valid)",
			manifest.Summary.EscapeRate, policy.MaxEscapeRate,
			manifest.Summary.MutationsSurvive, manifest.Summary.MutationsValid))
	}
	for _, survivor := range manifest.Survivors {
		if !survivor.Registered {
			manifest.PolicyViolations = append(manifest.PolicyViolations, fmt.Sprintf(
				"mutant %s survived and is not listed in mutation_policy.known_survivors", survivor.ID))
		}
	}

	switch {
	case in.MutationsSkipped:
		manifest.Verdict = VerdictPartial
	case len(manifest.PolicyViolations) > 0 ||
		manifest.Summary.ClaimsFailed > 0 ||
		manifest.Summary.ClaimsUnverified > 0 ||
		manifest.Summary.ClaimsIncomplete > 0 ||
		manifest.Summary.ClaimsPassed != manifest.Summary.Claims:
		manifest.Verdict = VerdictFail
	default:
		manifest.Verdict = VerdictPass
	}
	return manifest
}

// Write stores manifest.json and report.md in dir.
func Write(dir string, manifest *Manifest) (string, string, error) {
	if err := os.MkdirAll(filepath.Join(dir, "logs"), 0o755); err != nil {
		return "", "", err
	}
	jsonPath := filepath.Join(dir, "manifest.json")
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", "", err
	}
	encoded = append(encoded, '\n')
	if err := os.WriteFile(jsonPath, encoded, 0o644); err != nil {
		return "", "", err
	}
	reportPath := filepath.Join(dir, "report.md")
	if err := os.WriteFile(reportPath, []byte(RenderReport(manifest)), 0o644); err != nil {
		return "", "", err
	}
	return jsonPath, reportPath, nil
}

// RenderReport writes the human summary in Chinese, matching the repository's
// documentation convention, while keeping identifiers verbatim.
func RenderReport(m *Manifest) string {
	var b strings.Builder
	verdictLabel := map[string]string{
		VerdictPass:    "通过（所有主张均有新鲜证据）",
		VerdictFail:    "不通过（存在失败或未验证的主张）",
		VerdictPartial: "部分（跳过了变异证据，不能作为验收）",
	}[m.Verdict]
	fmt.Fprintf(&b, "# 可信证据报告：%s\n\n", filepath.Base(m.Spec))
	fmt.Fprintf(&b, "- 结论：**%s**\n", verdictLabel)
	fmt.Fprintf(&b, "- 生成时间：`%s`\n", m.GeneratedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "- 提交：`%s`（分支 `%s`）\n", shortCommit(m.Subject.Commit), m.Subject.Branch)
	fmt.Fprintf(&b, "- 工作区：%s\n", dirtyLabel(m.Subject))
	fmt.Fprintf(&b, "- 源码锚点：`sha256:%s`（%d 个跟踪文件，%d 字节）\n", m.Subject.SHA256, m.Subject.TrackedFiles, m.Subject.Bytes)
	fmt.Fprintf(&b, "- 规格锚点：`sha256:%s`\n", m.SpecSHA256)
	if len(m.Support) > 0 {
		fmt.Fprintf(&b, "- 规格支撑文件：%d 个\n", len(m.Support))
		for _, file := range m.Support {
			fmt.Fprintf(&b, "  - `%s` `sha256:%s`\n", file.Path, file.SHA256)
		}
	}
	fmt.Fprintf(&b, "- 工具：%s %s，总耗时 %.1fs\n\n", m.Tool.Name, m.Tool.Version, float64(m.DurationMS)/1000)

	b.WriteString("## 主张\n\n| 主张 | 结论 | 门禁 | 变异 |\n|---|---|---|---|\n")
	for _, claim := range m.Claims {
		fmt.Fprintf(&b, "| `%s` %s | %s | %s | %s |\n",
			claim.ID,
			escapeCell(claim.Statement),
			statusLabel(claim.Status),
			joinCode(claim.Gates),
			joinCode(claim.Mutations),
		)
	}
	b.WriteString("\n")

	b.WriteString("## 门禁\n\n| 门禁 | 主张 | 退出码 | 耗时 | 结论 |\n|---|---|---|---|---|\n")
	for _, gate := range m.Gates {
		claim := gate.Claim
		if gate.Observe {
			claim = "观察"
		}
		fmt.Fprintf(&b, "| `%s` | %s | %d | %.1fs | %s |\n",
			gate.ID, claim, gate.ExitCode, float64(gate.DurationMS)/1000,
			passLabel(gate.Passed))
	}
	b.WriteString("\n")

	if len(m.Mutations) > 0 {
		b.WriteString("## 变异（测试能否失败）\n\n| 变异 | 主张 | 文件 | 结果 | 说明 |\n|---|---|---|---|---|\n")
		for _, mutant := range m.Mutations {
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | %s | %s |\n",
				mutant.ID, mutant.Claim, mutant.File,
				mutationLabel(mutant.Status), escapeCell(mutant.Description))
		}
		b.WriteString("\n")

		b.WriteString("## 变异逃逸率\n\n")
		fmt.Fprintf(&b, "- 有效变异：%d（杀死 %d + 存活 %d）；无效 %d 不计入分母\n",
			m.Summary.MutationsValid, m.Summary.MutationsKilled,
			m.Summary.MutationsSurvive, m.Summary.MutationsInvalid)
		fmt.Fprintf(&b, "- 逃逸率：%.4f（%d / %d），上限 %.4f\n",
			m.Summary.EscapeRate, m.Summary.MutationsSurvive, m.Summary.MutationsValid,
			m.Summary.EscapeBudget)
		if m.MutationPolicy != nil && m.MutationPolicy.MinValidMutants > 0 {
			fmt.Fprintf(&b, "- 有效变异下限：%d\n", m.MutationPolicy.MinValidMutants)
		}
		if len(m.Survivors) > 0 {
			b.WriteString("\n| 存活变异 | 主张 | 是否登记 | 理由 |\n|---|---|---|---|\n")
			for _, survivor := range m.Survivors {
				registered := "否"
				if survivor.Registered {
					registered = "是"
				}
				fmt.Fprintf(&b, "| `%s` | `%s` | %s | %s |\n",
					survivor.ID, survivor.Claim, registered, escapeCell(survivor.Reason))
			}
			b.WriteString("\n")
		}
		if len(m.PolicyViolations) > 0 {
			b.WriteString("策略未通过：\n\n")
			for _, violation := range m.PolicyViolations {
				fmt.Fprintf(&b, "- %s\n", violation)
			}
			b.WriteString("\n")
		}
	}

	if len(m.Probes) > 0 {
		b.WriteString("## 环境探针\n\n| 探针 | 命令 | 退出码 | 输出 |\n|---|---|---|---|\n")
		for _, probe := range m.Probes {
			fmt.Fprintf(&b, "| `%s` | `%s` | %d | `%s` |\n",
				probe.Name, escapeCell(probe.Command), probe.ExitCode, escapeCell(firstLine(probe.OutputTail)))
		}
		b.WriteString("\n")
	}

	b.WriteString("## 未验证边界\n\n")
	if len(m.Limitations) == 0 {
		b.WriteString("- 规格未声明边界。缺少声明本身就是一条未验证边界。\n")
	} else {
		for _, limitation := range m.Limitations {
			fmt.Fprintf(&b, "- %s\n", limitation)
		}
	}
	b.WriteString("\n## 复核方式\n\n")
	b.WriteString("```\ntrustlab verify -manifest <此目录>/manifest.json -spec <规格>\n```\n\n")
	b.WriteString("`verify` 会重新计算源码锚点与规格锚点，并核对每条日志的 SHA-256。锚点或日志变化即视为证据失效。\n")
	return b.String()
}

// VerifyLogs recomputes every log digest and reports mismatches.
func VerifyLogs(manifestDir string, m *Manifest) []string {
	var problems []string
	check := func(name, relative, want string) {
		if relative == "" {
			problems = append(problems, fmt.Sprintf("%s: no log recorded", name))
			return
		}
		path := relative
		if !filepath.IsAbs(path) {
			path = filepath.Join(manifestDir, filepath.FromSlash(relative))
		}
		digest, err := DigestFile(path)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", name, err))
			return
		}
		if digest != want {
			problems = append(problems, fmt.Sprintf("%s: log digest changed", name))
		}
	}
	for _, gate := range m.Gates {
		check("gate "+gate.ID, gate.Log, gate.LogSHA256)
	}
	for _, mutant := range m.Mutations {
		check("mutation "+mutant.ID, mutant.Log, mutant.LogSHA256)
	}
	return problems
}

// DigestBytes returns the hex SHA-256 of data.
func DigestBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// DigestFile returns the hex SHA-256 of a file.
func DigestFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return DigestBytes(data), nil
}

// Tail returns at most limit characters from the end of s, starting at a line
// boundary when possible.
func Tail(s string, limit int) string {
	if limit <= 0 || len(s) <= limit {
		return s
	}
	cut := s[len(s)-limit:]
	if index := strings.IndexByte(cut, '\n'); index >= 0 && index+1 < len(cut) {
		cut = cut[index+1:]
	}
	return "…\n" + cut
}

// SanitizeID makes an identifier safe for a file name.
func SanitizeID(id string) string {
	var b strings.Builder
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "unnamed"
	}
	return b.String()
}

func statusLabel(status string) string {
	switch status {
	case ClaimPass:
		return "通过"
	case ClaimFail:
		return "**失败**"
	case ClaimUnverified:
		return "**未验证**"
	case ClaimIncomplete:
		return "**不完整**"
	default:
		return status
	}
}

func mutationLabel(status string) string {
	switch status {
	case mutation.Killed:
		return "已杀死"
	case mutation.Survived:
		return "**存活**"
	case mutation.Invalid:
		return "**无效**"
	default:
		return status
	}
}

func passLabel(passed bool) string {
	if passed {
		return "通过"
	}
	return "**失败**"
}

func joinCode(values []string) string {
	if len(values) == 0 {
		return "—"
	}
	quoted := make([]string, 0, len(values))
	for _, value := range values {
		quoted = append(quoted, "`"+value+"`")
	}
	return strings.Join(quoted, " ")
}

func shortCommit(commit string) string {
	if len(commit) > 12 {
		return commit[:12]
	}
	if commit == "" {
		return "<no commit>"
	}
	return commit
}

func dirtyLabel(subject Subject) string {
	if !subject.Dirty {
		return "干净"
	}
	if len(subject.DirtyPaths) == 0 {
		return "**有未提交改动**"
	}
	return "**有未提交改动**：" + strings.Join(subject.DirtyPaths, "; ")
}

func escapeCell(value string) string {
	value = strings.ReplaceAll(value, "|", `\|`)
	value = strings.ReplaceAll(value, "\n", " ")
	return value
}

func firstLine(value string) string {
	if index := strings.IndexByte(value, '\n'); index >= 0 {
		return value[:index]
	}
	return value
}
