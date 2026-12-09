package mutation

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chenjpu/trustlab/internal/execx"
	"github.com/chenjpu/trustlab/internal/spec"
)

func TestApplyRequiresExactlyOneMatch(t *testing.T) {
	t.Parallel()
	mutation := spec.Mutation{File: "x.go", Find: "a", Replace: "b"}
	if _, err := apply([]byte("a a"), mutation); err == nil || !strings.Contains(err.Error(), "occurs 2 times") {
		t.Fatalf("apply error = %v, want a duplicate-match error", err)
	}
	if _, err := apply([]byte("zzz"), mutation); err == nil || !strings.Contains(err.Error(), "occurs 0 times") {
		t.Fatalf("apply error = %v, want a missing-match error", err)
	}
	updated, err := apply([]byte("a"), mutation)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if string(updated) != "b" {
		t.Fatalf("apply = %q, want b", updated)
	}
}

func TestApplyHandlesCRLF(t *testing.T) {
	t.Parallel()
	mutation := spec.Mutation{File: "x.go", Find: "a\nb", Replace: "a\nc"}
	updated, err := apply([]byte("a\r\nb\r\n"), mutation)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if string(updated) != "a\r\nc\r\n" {
		t.Fatalf("apply = %q, want CRLF preserved", updated)
	}
}

func writeTestModule(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.invalid/mutationtest\n\ngo 1.24\n",
		"x.go":   "package mutationtest\n\n// Value is the mutation target.\nfunc Value() int { return 1 }\n",
		"x_test.go": `package mutationtest

import "testing"

func TestValue(t *testing.T) {
	if Value() != 1 {
		t.Fatal("Value changed")
	}
}
`,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestWorkspaceKillsAndSurvives(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	module := writeTestModule(t)
	workspace, err := NewWorkspace(ctx, module, false)
	if err != nil {
		t.Fatalf("NewWorkspace: %v", err)
	}
	t.Cleanup(func() { _ = workspace.Close() })

	command := "go test -count=1 -run TestValue ."
	killed, err := workspace.Run(ctx, execx.Runner{}, spec.Mutation{
		ID:             "kills",
		Claim:          "C1",
		File:           "x.go",
		Find:           "return 1",
		Replace:        "return 2",
		Test:           command,
		TimeoutSeconds: 120,
	})
	if err != nil {
		t.Fatalf("Run(kills): %v", err)
	}
	if killed.Status != Killed {
		t.Fatalf("kills status = %s (%s), want killed; baseline exit %d, output %s",
			killed.Status, killed.Reason, killed.Baseline.ExitCode, killed.Run.Combined())
	}

	survived, err := workspace.Run(ctx, execx.Runner{}, spec.Mutation{
		ID:             "survives",
		Claim:          "C1",
		File:           "x.go",
		Find:           "return 1",
		Replace:        "return 1 + 0",
		Test:           command,
		TimeoutSeconds: 120,
	})
	if err != nil {
		t.Fatalf("Run(survives): %v", err)
	}
	if survived.Status != Survived {
		t.Fatalf("survives status = %s (%s), want survived", survived.Status, survived.Reason)
	}

	invalid, err := workspace.Run(ctx, execx.Runner{}, spec.Mutation{
		ID:             "invalid",
		Claim:          "C1",
		File:           "x.go",
		Find:           "Value",
		Replace:        "Other",
		Test:           command,
		TimeoutSeconds: 120,
	})
	if err != nil {
		t.Fatalf("Run(invalid): %v", err)
	}
	if invalid.Status != Invalid {
		t.Fatalf("duplicate target status = %s (%s), want invalid", invalid.Status, invalid.Reason)
	}
}

func TestWorkspaceDetectsBrokenBaseline(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	module := writeTestModule(t)
	workspace, err := NewWorkspace(ctx, module, false)
	if err != nil {
		t.Fatalf("NewWorkspace: %v", err)
	}
	t.Cleanup(func() { _ = workspace.Close() })

	result, err := workspace.Run(ctx, execx.Runner{}, spec.Mutation{
		ID:             "broken-baseline",
		Claim:          "C1",
		File:           "x.go",
		Find:           "return 1",
		Replace:        "return 2",
		Test:           "go test -run TestDoesNotExist ./does-not-exist",
		TimeoutSeconds: 120,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.Status != Invalid {
		t.Fatalf("status = %s, want invalid", result.Status)
	}
	if !strings.Contains(result.Reason, "baseline") {
		t.Fatalf("reason = %q, want a baseline failure", result.Reason)
	}
}
