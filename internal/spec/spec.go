// Package spec loads and validates a trustlab specification. A specification
// is the executable form of a claim: each claim names the gates and mutation
// tests that would falsify it.
package spec

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// SchemaVersion is the only specification schema this binary accepts.
const SchemaVersion = 1

// Defaults for optional timeout fields.
const (
	DefaultGateTimeout     = 20 * time.Minute
	DefaultMutationTimeout = 10 * time.Minute
	DefaultProbeTimeout    = 2 * time.Minute
)

// Spec is one subject and the evidence that must be produced for it.
type Spec struct {
	Schema      int        `json:"schema"`
	Name        string     `json:"name"`
	ModuleDir   string     `json:"module_dir"`
	Runner      Runner     `json:"runner"`
	Probes      []Probe    `json:"probes,omitempty"`
	Gates       []Gate     `json:"gates"`
	Mutations   []Mutation `json:"mutations,omitempty"`
	Claims      []Claim    `json:"claims"`
	Limitations []string   `json:"limitations,omitempty"`

	// MutationPolicy turns the mutation suite into a measured escape rate. It is
	// optional: without it any survivor fails the run, which is the behaviour
	// every existing specification already has.
	MutationPolicy *MutationPolicy `json:"mutation_policy,omitempty"`

	// SupportFiles are scripts or fixtures a gate command invokes. Their bytes
	// are folded into the spec anchor, so a gate cannot silently change
	// behaviour while verify still reports the old spec as fresh.
	SupportFiles []string `json:"support_files,omitempty"`

	// BaseDir is the directory holding the specification. ModuleDir is resolved
	// against it by Load.
	BaseDir string `json:"-"`

	// raw and support are resolved by Load; Anchor is computed from them.
	raw     []byte
	support []SupportFile
}

// SupportFile is one resolved support file and its content digest. The path is
// recorded exactly as the specification wrote it, so a reviewer can find it.
type SupportFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Runner selects where commands execute.
type Runner struct {
	Kind   string            `json:"kind"`
	Distro string            `json:"distro,omitempty"`
	Env    map[string]string `json:"env,omitempty"`
}

// Probe records a tool or environment fact without turning it into a gate.
type Probe struct {
	Name           string `json:"name"`
	Command        string `json:"command"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

// Gate is one command whose result is evidence for a claim.
type Gate struct {
	ID             string `json:"id"`
	Claim          string `json:"claim,omitempty"`
	Command        string `json:"command"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
	// Observe marks a non-binding observation. An observation may fail without
	// rejecting a claim, but it is still recorded in the manifest.
	Observe bool   `json:"observe,omitempty"`
	Expect  Expect `json:"expect"`
}

// Expect is the assertion applied to a gate command.
type Expect struct {
	ExitCode       *int   `json:"exit_code,omitempty"`
	StdoutEmpty    bool   `json:"stdout_empty,omitempty"`
	StdoutContains string `json:"stdout_contains,omitempty"`
	StderrContains string `json:"stderr_contains,omitempty"`
	OutputContains string `json:"output_contains,omitempty"`
	// OutputExcludes lists substrings that must not appear in the combined
	// output. Validate requires it on every gate except a module-wide run
	// without a filter: go test exits zero and prints "no tests to run" or
	// "no fuzz tests to fuzz" when the selection matched nothing, so an
	// exit-code check alone cannot tell a passing test from a deleted one.
	OutputExcludes []string `json:"output_excludes,omitempty"`
}

// noRunMessages are what the Go test binary prints when it finds nothing to
// run: no test files in the package, no test matching the -run filter, or no
// fuzz target matching -fuzz. Validate requires a gate that names a package to
// forbid all three, so a renamed test or fuzz target cannot leave it green
// while proving nothing.
//
// A gate that spans the module with ./... and filters nothing is exempt: such a
// run legitimately reports "? pkg [no test files]" for the packages that have
// no tests, and "ok pkg [no tests to run]" for a package whose test file holds
// only TestMain.
var noRunMessages = []string{
	"no tests to run",
	"no test files",
	"no fuzz tests to fuzz",
}

// Mutation is one textual change that the named test command must detect.
type Mutation struct {
	ID             string `json:"id"`
	Claim          string `json:"claim"`
	File           string `json:"file"`
	Find           string `json:"find"`
	Replace        string `json:"replace"`
	Test           string `json:"test"`
	Description    string `json:"description,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

// Claim is a falsifiable statement about the subject.
type Claim struct {
	ID        string   `json:"id"`
	Statement string   `json:"statement"`
	Tests     []string `json:"tests,omitempty"`
	Note      string   `json:"note,omitempty"`
}

// MutationPolicy is the escape budget for one specification. The escape rate is
// the share of valid mutants that survive: survived / (killed + survived).
// Invalid mutants are excluded, because they prove nothing either way.
//
// A survivor is only acceptable when it is also named in KnownSurvivors with a
// reason. The two checks are independent: the budget bounds how many escapes a
// run tolerates, the registry forces each tolerated escape to be explained.
type MutationPolicy struct {
	// MaxEscapeRate is the largest tolerated escape rate, in [0, 1]. Zero, the
	// default, means every survivor fails the run.
	MaxEscapeRate float64 `json:"max_escape_rate"`
	// MinValidMutants refuses a suite that shrank. Zero disables the floor.
	MinValidMutants int `json:"min_valid_mutants,omitempty"`
	// KnownSurvivors lists mutants that are allowed to survive, each with the
	// reason it is considered equivalent or unreachable.
	KnownSurvivors []KnownSurvivor `json:"known_survivors,omitempty"`
}

// KnownSurvivor is one accepted escape.
type KnownSurvivor struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// Policy returns the effective mutation policy: the declared one, or a strict
// zero-budget policy when the specification says nothing.
func (s *Spec) Policy() MutationPolicy {
	if s.MutationPolicy == nil {
		return MutationPolicy{}
	}
	return *s.MutationPolicy
}

// SurvivesByDesign reports whether id is a registered survivor and why.
func (s *Spec) SurvivesByDesign(id string) (string, bool) {
	if s.MutationPolicy == nil {
		return "", false
	}
	for _, survivor := range s.MutationPolicy.KnownSurvivors {
		if survivor.ID == id {
			return survivor.Reason, true
		}
	}
	return "", false
}

// Timeout returns the effective gate timeout.
func (g Gate) Timeout() time.Duration {
	if g.TimeoutSeconds <= 0 {
		return DefaultGateTimeout
	}
	return time.Duration(g.TimeoutSeconds) * time.Second
}

// Timeout returns the effective mutation timeout.
func (m Mutation) Timeout() time.Duration {
	if m.TimeoutSeconds <= 0 {
		return DefaultMutationTimeout
	}
	return time.Duration(m.TimeoutSeconds) * time.Second
}

// Timeout returns the effective probe timeout.
func (p Probe) Timeout() time.Duration {
	if p.TimeoutSeconds <= 0 {
		return DefaultProbeTimeout
	}
	return time.Duration(p.TimeoutSeconds) * time.Second
}

// envReference matches the ${NAME} form only. A bare $NAME is left alone so a
// value that legitimately contains a dollar sign is not rewritten by accident.
var envReference = regexp.MustCompile(`\$\{[A-Za-z_][A-Za-z0-9_]*\}`)

// expandEnv resolves ${NAME} references in runner environment values from the
// process environment. A specification lives in the repository and a module
// cache path lives on one machine, so the spec names the variable instead of
// the path. An entry whose value is only references that resolve to nothing is
// dropped, because setting it to the empty string would shadow the tool's own
// default.
func expandEnv(env map[string]string) map[string]string {
	if len(env) == 0 {
		return env
	}
	expanded := make(map[string]string, len(env))
	for key, value := range env {
		hadReference := false
		resolved := envReference.ReplaceAllStringFunc(value, func(reference string) string {
			hadReference = true
			return os.Getenv(reference[2 : len(reference)-1])
		})
		if hadReference && resolved == "" {
			continue
		}
		expanded[key] = resolved
	}
	return expanded
}

// Load reads, resolves, and validates a specification.
func Load(path string) (*Spec, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve spec path: %w", err)
	}
	data, err := os.ReadFile(absolute)
	if err != nil {
		return nil, fmt.Errorf("read spec: %w", err)
	}
	var loaded Spec
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&loaded); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	loaded.BaseDir = filepath.Dir(absolute)
	loaded.raw = data
	loaded.Runner.Env = expandEnv(loaded.Runner.Env)
	if !filepath.IsAbs(loaded.ModuleDir) {
		loaded.ModuleDir = filepath.Join(loaded.BaseDir, loaded.ModuleDir)
	}
	loaded.ModuleDir = filepath.Clean(loaded.ModuleDir)
	if err := loaded.resolveSupportFiles(); err != nil {
		return nil, err
	}
	for index := range loaded.Gates {
		if loaded.Gates[index].Expect.ExitCode == nil {
			zero := 0
			loaded.Gates[index].Expect.ExitCode = &zero
		}
	}
	if err := loaded.Validate(); err != nil {
		return nil, err
	}
	return &loaded, nil
}

// resolveSupportFiles reads every declared support file once. The digest is
// computed from the bytes actually on disk when the spec is loaded, which is
// the same moment the gates are about to run.
func (s *Spec) resolveSupportFiles() error {
	seen := make(map[string]bool, len(s.SupportFiles))
	for index, name := range s.SupportFiles {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("support_files[%d] is empty", index)
		}
		path := name
		if !filepath.IsAbs(path) {
			path = filepath.Join(s.BaseDir, path)
		}
		path = filepath.Clean(path)
		if seen[path] {
			return fmt.Errorf("support file %q is listed twice", name)
		}
		seen[path] = true
		info, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("support file %q: %w", name, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("support file %q is not a regular file", name)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("support file %q: %w", name, err)
		}
		s.support = append(s.support, SupportFile{
			Path:   filepath.ToSlash(name),
			SHA256: digest(data),
		})
	}
	return nil
}

// Anchor returns the spec anchor: the SHA-256 of the raw specification with
// every support file folded in. With no support files this is exactly the
// SHA-256 of the specification file, which keeps older evidence valid.
//
// Support files are chained in sorted path order so the fold itself is
// deterministic; changing the list order still changes the raw spec bytes and
// therefore the anchor.
func (s *Spec) Anchor() string {
	chain := sha256.Sum256(s.raw)
	if len(s.support) == 0 {
		return hex.EncodeToString(chain[:])
	}
	files := append([]SupportFile(nil), s.support...)
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	current := chain[:]
	for _, file := range files {
		next := sha256.New()
		next.Write(current)
		next.Write([]byte{0})
		next.Write([]byte(file.Path))
		next.Write([]byte{0})
		next.Write([]byte(file.SHA256))
		next.Write([]byte{0})
		current = next.Sum(nil)
	}
	return hex.EncodeToString(current)
}

// Support returns the resolved support files in declaration order.
func (s *Spec) Support() []SupportFile {
	return append([]SupportFile(nil), s.support...)
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Validate rejects a specification that could produce ambiguous evidence.
func (s *Spec) Validate() error {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	if s.Schema != SchemaVersion {
		add("schema = %d, want %d", s.Schema, SchemaVersion)
	}
	if strings.TrimSpace(s.Name) == "" {
		add("name is empty")
	}
	if strings.TrimSpace(s.ModuleDir) == "" {
		add("module_dir is empty")
	} else if info, err := os.Stat(s.ModuleDir); err != nil {
		add("module_dir %q: %v", s.ModuleDir, err)
	} else if !info.IsDir() {
		add("module_dir %q is not a directory", s.ModuleDir)
	}
	switch s.Runner.Kind {
	case "", "local":
	case "wsl":
		if s.Runner.Distro == "" {
			add("runner.kind is wsl but runner.distro is empty")
		}
	default:
		add("runner.kind = %q, want local or wsl", s.Runner.Kind)
	}

	claims := make(map[string]bool, len(s.Claims))
	for index, claim := range s.Claims {
		switch {
		case strings.TrimSpace(claim.ID) == "":
			add("claims[%d].id is empty", index)
			continue
		case claims[claim.ID]:
			add("claim id %q is duplicated", claim.ID)
		}
		claims[claim.ID] = true
		if strings.TrimSpace(claim.Statement) == "" {
			add("claim %q has no statement", claim.ID)
		}
	}

	gates := make(map[string]bool, len(s.Gates))
	evidence := make(map[string]bool, len(s.Claims))
	for index, gate := range s.Gates {
		switch {
		case strings.TrimSpace(gate.ID) == "":
			add("gates[%d].id is empty", index)
			continue
		case gates[gate.ID]:
			add("gate id %q is duplicated", gate.ID)
		}
		gates[gate.ID] = true
		if strings.TrimSpace(gate.Command) == "" {
			add("gate %q has no command", gate.ID)
		} else if !moduleWideUnfiltered(gate.Command) {
			// A gate that names a package must refuse the run in which the tool
			// reported that it found nothing to execute. go test exits zero in
			// that case, so without this an empty selection reads exactly like
			// a pass. The rule covers script gates too, because the evaluator
			// cannot know what a script runs.
			for _, forbidden := range noRunMessages {
				if !slices.Contains(gate.Expect.OutputExcludes, forbidden) {
					add("gate %q does not forbid %q in its output", gate.ID, forbidden)
				}
			}
		}
		if gate.TimeoutSeconds < 0 {
			add("gate %q has a negative timeout", gate.ID)
		}
		if gate.Claim != "" && !claims[gate.Claim] {
			add("gate %q references unknown claim %q", gate.ID, gate.Claim)
		}
		if !gate.Observe {
			if gate.Claim == "" {
				add("gate %q is binding but has no claim", gate.ID)
			} else {
				evidence[gate.Claim] = true
			}
		}
	}

	mutations := make(map[string]bool, len(s.Mutations))
	for index, mutation := range s.Mutations {
		switch {
		case strings.TrimSpace(mutation.ID) == "":
			add("mutations[%d].id is empty", index)
			continue
		case mutations[mutation.ID]:
			add("mutation id %q is duplicated", mutation.ID)
		}
		mutations[mutation.ID] = true
		if !claims[mutation.Claim] {
			add("mutation %q references unknown claim %q", mutation.ID, mutation.Claim)
		}
		if strings.TrimSpace(mutation.File) == "" {
			add("mutation %q has no file", mutation.ID)
		} else if _, err := os.Stat(filepath.Join(s.ModuleDir, filepath.FromSlash(mutation.File))); err != nil {
			add("mutation %q file %q: %v", mutation.ID, mutation.File, err)
		}
		if mutation.Find == "" {
			add("mutation %q has an empty find string", mutation.ID)
		}
		if mutation.Find == mutation.Replace {
			add("mutation %q does not change the file", mutation.ID)
		}
		if strings.TrimSpace(mutation.Test) == "" {
			add("mutation %q has no test command", mutation.ID)
		}
		if mutation.TimeoutSeconds < 0 {
			add("mutation %q has a negative timeout", mutation.ID)
		}
		evidence[mutation.Claim] = true
	}

	for _, claim := range s.Claims {
		if claim.ID != "" && !evidence[claim.ID] {
			add("claim %q has no gate or mutation evidence", claim.ID)
		}
	}

	// The policy is part of the promise, so a malformed budget or a registry
	// entry naming a mutant that does not exist is a specification error, not a
	// runtime surprise.
	if policy := s.MutationPolicy; policy != nil {
		if policy.MaxEscapeRate < 0 || policy.MaxEscapeRate > 1 {
			add("mutation_policy.max_escape_rate = %v, want a value in [0, 1]", policy.MaxEscapeRate)
		}
		if policy.MinValidMutants < 0 {
			add("mutation_policy.min_valid_mutants = %d, want >= 0", policy.MinValidMutants)
		}
		if policy.MinValidMutants > len(s.Mutations) {
			add("mutation_policy.min_valid_mutants = %d, but the spec declares only %d mutation(s)", policy.MinValidMutants, len(s.Mutations))
		}
		seenSurvivor := make(map[string]bool, len(policy.KnownSurvivors))
		for index, survivor := range policy.KnownSurvivors {
			switch {
			case strings.TrimSpace(survivor.ID) == "":
				add("mutation_policy.known_survivors[%d] has an empty id", index)
			case seenSurvivor[survivor.ID]:
				add("known survivor %q is listed twice", survivor.ID)
			case !mutations[survivor.ID]:
				add("known survivor %q is not a declared mutation", survivor.ID)
			}
			seenSurvivor[survivor.ID] = true
			if strings.TrimSpace(survivor.Reason) == "" {
				add("known survivor %q has no reason", survivor.ID)
			}
		}
	}

	if len(problems) > 0 {
		return fmt.Errorf("invalid spec: %s", strings.Join(problems, "; "))
	}
	return nil
}

// moduleWideUnfiltered reports whether a command runs every package without a
// selection filter. Only that shape is exempt from the no-run exclusions: the
// messages are legitimate for a module-wide run, but a -run or -fuzz on top of
// it can still match nothing, and go test still exits zero in that case.
func moduleWideUnfiltered(command string) bool {
	if !strings.Contains(command, "./...") {
		return false
	}
	for _, field := range strings.Fields(command) {
		switch {
		case field == "-run", strings.HasPrefix(field, "-run="),
			field == "-fuzz", strings.HasPrefix(field, "-fuzz="):
			return false
		}
	}
	return true
}
