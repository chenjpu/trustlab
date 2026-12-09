package spec_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chenjpu/trustlab/internal/spec"
)

func writeSpec(t *testing.T, root string, value spec.Spec) string {
	t.Helper()
	encodeSpec(t, root, value)
	return filepath.Join(root, "trustlab.json")
}

func encodeSpec(t *testing.T, root string, value spec.Spec) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal spec: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "trustlab.json"), data, 0o644); err != nil {
		t.Fatalf("write spec: %v", err)
	}
}

func validSpec() spec.Spec {
	return spec.Spec{
		Schema:    1,
		Name:      "example",
		ModuleDir: "module",
		Gates: []spec.Gate{{
			ID:      "vet",
			Claim:   "C1",
			Command: "go vet ./...",
			Expect:  spec.Expect{OutputExcludes: noRunExclusions()},
		}},
		Claims: []spec.Claim{{
			ID:        "C1",
			Statement: "the module passes vet",
		}},
	}
}

// noRunExclusions are the messages every gate must forbid: go test exits zero
// when it finds nothing to run, so a gate that tolerates them can be green
// without executing anything.
func noRunExclusions() []string {
	return []string{"no tests to run", "no test files", "no fuzz tests to fuzz"}
}

func TestLoadResolvesModuleAndDefaults(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "module"), 0o755); err != nil {
		t.Fatal(err)
	}
	path := writeSpec(t, root, validSpec())
	loaded, err := spec.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if want := filepath.Join(root, "module"); loaded.ModuleDir != want {
		t.Fatalf("ModuleDir = %q, want %q", loaded.ModuleDir, want)
	}
	if loaded.Gates[0].Expect.ExitCode == nil || *loaded.Gates[0].Expect.ExitCode != 0 {
		t.Fatalf("default exit code = %v, want 0", loaded.Gates[0].Expect.ExitCode)
	}
	if got := loaded.Gates[0].Timeout(); got != spec.DefaultGateTimeout {
		t.Fatalf("default gate timeout = %s, want %s", got, spec.DefaultGateTimeout)
	}
}

func TestValidateRejectsUnknownClaim(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "module"), 0o755); err != nil {
		t.Fatal(err)
	}
	value := validSpec()
	value.Gates[0].Claim = "C9"
	_, err := spec.Load(writeSpec(t, root, value))
	if err == nil || !strings.Contains(err.Error(), `unknown claim "C9"`) {
		t.Fatalf("Load error = %v, want an unknown claim error", err)
	}
}

// bareGateSpec returns a valid specification whose single-package gate declares
// no output exclusions, the shape that can pass while running nothing.
func bareGateSpec(t *testing.T) (string, spec.Spec) {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "module"), 0o755); err != nil {
		t.Fatal(err)
	}
	value := validSpec()
	value.Gates[0].Command = "go test -race -count=1 -run '^TestGuard$' ."
	value.Gates[0].Expect = spec.Expect{}
	return root, value
}

func TestValidateRejectsGateWithoutNoRunExclusions(t *testing.T) {
	t.Parallel()
	root, value := bareGateSpec(t)
	_, err := spec.Load(writeSpec(t, root, value))
	if err == nil || !strings.Contains(err.Error(), `does not forbid "no fuzz tests to fuzz"`) {
		t.Fatalf("Load error = %v, want a missing no-run exclusion error", err)
	}
}

func TestValidateAcceptsGateWithNoRunExclusions(t *testing.T) {
	t.Parallel()
	root, value := bareGateSpec(t)
	value.Gates[0].Expect = spec.Expect{OutputExcludes: noRunExclusions()}
	loaded, err := spec.Load(writeSpec(t, root, value))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := loaded.Gates[0].Expect.OutputExcludes; len(got) != len(noRunExclusions()) {
		t.Fatalf("OutputExcludes = %v, want every no-run message", got)
	}
	if loaded.Gates[0].Expect.ExitCode == nil || *loaded.Gates[0].Expect.ExitCode != 0 {
		t.Fatalf("default exit code = %v, want 0", loaded.Gates[0].Expect.ExitCode)
	}
}

// TestValidateExemptsModuleWideGates pins the ./... carve-out: a run over every
// package legitimately prints "no test files" and "no tests to run" for the
// packages that have nothing to run, so requiring the exclusions there would
// reject a correct gate.
func TestValidateExemptsModuleWideGates(t *testing.T) {
	t.Parallel()
	root, value := bareGateSpec(t)
	value.Gates[0].Command = "go test -race -count=1 ./..."
	loaded, err := spec.Load(writeSpec(t, root, value))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := loaded.Gates[0].Expect.OutputExcludes; len(got) != 0 {
		t.Fatalf("OutputExcludes = %v, want none required for a module-wide gate", got)
	}
}

// TestValidateRejectsFilteredModuleWideGate pins the other half of the carve-out:
// ./... only excuses the messages when nothing filters the run, because a -run
// on top of it can still match nothing.
func TestValidateRejectsFilteredModuleWideGate(t *testing.T) {
	t.Parallel()
	root, value := bareGateSpec(t)
	value.Gates[0].Command = "go test -race -count=1 -run '^TestGuard$' ./..."
	_, err := spec.Load(writeSpec(t, root, value))
	if err == nil || !strings.Contains(err.Error(), `does not forbid "no tests to run"`) {
		t.Fatalf("Load error = %v, want a missing no-run exclusion error", err)
	}
}

func TestValidateRejectsClaimWithoutEvidence(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "module"), 0o755); err != nil {
		t.Fatal(err)
	}
	value := validSpec()
	value.Claims = append(value.Claims, spec.Claim{ID: "C2", Statement: "nothing proves this"})
	_, err := spec.Load(writeSpec(t, root, value))
	if err == nil || !strings.Contains(err.Error(), `claim "C2" has no gate or mutation evidence`) {
		t.Fatalf("Load error = %v, want a missing-evidence error", err)
	}
}

func TestValidateRejectsNoopMutation(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	module := filepath.Join(root, "module")
	if err := os.MkdirAll(module, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(module, "x.go"), []byte("package x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	value := validSpec()
	value.Mutations = []spec.Mutation{{
		ID:      "M1",
		Claim:   "C1",
		File:    "x.go",
		Find:    "package x",
		Replace: "package x",
		Test:    "go test ./...",
	}}
	_, err := spec.Load(writeSpec(t, root, value))
	if err == nil || !strings.Contains(err.Error(), "does not change the file") {
		t.Fatalf("Load error = %v, want a no-op mutation error", err)
	}
}

func TestValidateRejectsUnknownFields(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "module"), 0o755); err != nil {
		t.Fatal(err)
	}
	specPath := filepath.Join(root, "trustlab.json")
	if err := os.WriteFile(specPath, []byte(`{"schema":1,"name":"x","module_dir":"module","gates":[],"claims":[],"surprise":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := spec.Load(specPath)
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("Load error = %v, want an unknown field error", err)
	}
}

func TestAnchorWithoutSupportFilesIsSpecDigest(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "module"), 0o755); err != nil {
		t.Fatal(err)
	}
	path := writeSpec(t, root, validSpec())
	loaded, err := spec.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if got, want := loaded.Anchor(), hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("Anchor() = %s, want the plain spec digest %s", got, want)
	}
}

func TestSupportFilesFoldIntoAnchor(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "module"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "gate.sh")
	if err := os.WriteFile(script, []byte("exit 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	value := validSpec()
	value.SupportFiles = []string{"gate.sh"}
	path := writeSpec(t, root, value)

	loaded, err := spec.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	support := loaded.Support()
	if len(support) != 1 || support[0].Path != "gate.sh" {
		t.Fatalf("Support() = %+v, want one gate.sh entry", support)
	}
	sum := sha256.Sum256([]byte("exit 0\n"))
	if want := hex.EncodeToString(sum[:]); support[0].SHA256 != want {
		t.Fatalf("support digest = %s, want %s", support[0].SHA256, want)
	}
	first := loaded.Anchor()

	if err := os.WriteFile(script, []byte("exit 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	reloaded, err := spec.Load(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.Anchor() == first {
		t.Fatal("Anchor() did not change after the support file changed")
	}
}

func TestLoadRejectsMissingSupportFile(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "module"), 0o755); err != nil {
		t.Fatal(err)
	}
	value := validSpec()
	value.SupportFiles = []string{"missing.sh"}
	_, err := spec.Load(writeSpec(t, root, value))
	if err == nil || !strings.Contains(err.Error(), `support file "missing.sh"`) {
		t.Fatalf("Load error = %v, want a missing support file error", err)
	}
}

// policySpec returns a valid specification with one real mutant target, ready
// for a mutation policy.
func policySpec(t *testing.T) (string, spec.Spec) {
	t.Helper()
	root := t.TempDir()
	module := filepath.Join(root, "module")
	if err := os.MkdirAll(module, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(module, "x.go"), []byte("package module\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	value := validSpec()
	value.Mutations = []spec.Mutation{{
		ID:      "m1",
		Claim:   "C1",
		File:    "x.go",
		Find:    "package module",
		Replace: "package other",
		Test:    "go test ./...",
	}}
	return root, value
}

func TestValidateAcceptsMutationPolicy(t *testing.T) {
	t.Parallel()
	root, value := policySpec(t)
	value.MutationPolicy = &spec.MutationPolicy{
		MaxEscapeRate:   0.1,
		MinValidMutants: 1,
		KnownSurvivors:  []spec.KnownSurvivor{{ID: "m1", Reason: "equivalent: the branch cannot be reached"}},
	}
	loaded, err := spec.Load(writeSpec(t, root, value))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := loaded.Policy().MaxEscapeRate; got != 0.1 {
		t.Fatalf("policy escape budget = %v, want 0.1", got)
	}
	if reason, ok := loaded.SurvivesByDesign("m1"); !ok || reason == "" {
		t.Fatalf("SurvivesByDesign(m1) = %q, %v, want a reason", reason, ok)
	}
	if _, ok := loaded.SurvivesByDesign("m2"); ok {
		t.Fatal("SurvivesByDesign(m2) = true, want false")
	}
}

func TestValidateRejectsMalformedMutationPolicy(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		policy spec.MutationPolicy
		want   string
	}{
		{
			name:   "rate above one",
			policy: spec.MutationPolicy{MaxEscapeRate: 1.5},
			want:   "max_escape_rate",
		},
		{
			name:   "floor above the suite",
			policy: spec.MutationPolicy{MinValidMutants: 2},
			want:   "declares only 1 mutation",
		},
		{
			name:   "registry names an unknown mutant",
			policy: spec.MutationPolicy{KnownSurvivors: []spec.KnownSurvivor{{ID: "m9", Reason: "why"}}},
			want:   `known survivor "m9" is not a declared mutation`,
		},
		{
			name:   "registry entry has no reason",
			policy: spec.MutationPolicy{KnownSurvivors: []spec.KnownSurvivor{{ID: "m1"}}},
			want:   `known survivor "m1" has no reason`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root, value := policySpec(t)
			value.MutationPolicy = &tc.policy
			_, err := spec.Load(writeSpec(t, root, value))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error = %v, want %q", err, tc.want)
			}
		})
	}
}

// TestLoadExpandsRunnerEnvReferences pins the rule that lets a specification
// name a machine-specific location without committing it: ${NAME} is resolved
// from the environment, a value that is only unset references is dropped, and a
// bare dollar sign is left alone.
func TestLoadExpandsRunnerEnvReferences(t *testing.T) {
	t.Setenv("TRUSTLAB_TEST_CACHE", "/host/cache")
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "module"), 0o755); err != nil {
		t.Fatal(err)
	}
	value := validSpec()
	value.Runner = spec.Runner{Kind: "wsl", Distro: "Ubuntu", Env: map[string]string{
		"GOMODCACHE":   "${TRUSTLAB_TEST_CACHE}",
		"CGO_ENABLED":  "1",
		"UNSET_ONLY":   "${TRUSTLAB_TEST_VARIABLE_THAT_DOES_NOT_EXIST}",
		"LITERAL_CASH": "-ldflags=$ORIGIN",
	}}
	loaded, err := spec.Load(writeSpec(t, root, value))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	env := loaded.Runner.Env
	if got := env["GOMODCACHE"]; got != "/host/cache" {
		t.Fatalf("GOMODCACHE = %q, want the expanded value", got)
	}
	if got := env["CGO_ENABLED"]; got != "1" {
		t.Fatalf("CGO_ENABLED = %q, want 1", got)
	}
	if got, ok := env["UNSET_ONLY"]; ok {
		t.Fatalf("UNSET_ONLY = %q, want the entry dropped rather than set to an empty string", got)
	}
	if got := env["LITERAL_CASH"]; got != "-ldflags=$ORIGIN" {
		t.Fatalf("LITERAL_CASH = %q, want the bare reference untouched", got)
	}
}
