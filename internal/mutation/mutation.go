// Package mutation checks that the tests can actually fail. A mutation edits
// one exact line in a throwaway copy of the module, runs the test that is
// supposed to catch it, and records whether the test noticed. A mutant that
// survives is a hole in the evidence, not a curiosity.
package mutation

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/chenjpu/trustlab/internal/execx"
	"github.com/chenjpu/trustlab/internal/spec"
)

// Status values for a mutation run.
const (
	Killed   = "killed"
	Survived = "survived"
	Invalid  = "invalid"
)

// Workspace is a disposable copy of the subject. One copy is reused for every
// mutant so the Go build cache stays warm; each mutant is restored before the
// next one starts.
type Workspace struct {
	// Dir is the copy that mutants are applied to.
	Dir string

	keep      bool
	baselines map[string]baseline
}

type baseline struct {
	run execx.Result
}

// NewWorkspace copies the module into a temporary directory.
func NewWorkspace(ctx context.Context, moduleDir string, keep bool) (*Workspace, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	temp, err := os.MkdirTemp("", "trustlab-mut-")
	if err != nil {
		return nil, fmt.Errorf("create mutation workspace: %w", err)
	}
	target := filepath.Join(temp, "module")
	if err := copyTree(moduleDir, target); err != nil {
		_ = os.RemoveAll(temp)
		return nil, fmt.Errorf("copy module: %w", err)
	}
	return &Workspace{Dir: target, keep: keep, baselines: make(map[string]baseline)}, nil
}

// Close removes the workspace unless keep was requested.
func (w *Workspace) Close() error {
	if w.keep {
		return nil
	}
	return os.RemoveAll(filepath.Dir(w.Dir))
}

// Baseline runs a test command against the unmodified copy. The result is
// cached per command, so six mutants with the same test pay for it once.
func (w *Workspace) Baseline(ctx context.Context, runner execx.Runner, command string, timeout time.Duration) execx.Result {
	key := command
	if cached, ok := w.baselines[key]; ok {
		return cached.run
	}
	run := runner.Run(ctx, w.Dir, command, timeout)
	w.baselines[key] = baseline{run: run}
	return run
}

// Result is one mutation attempt.
type Result struct {
	Mutation spec.Mutation
	Status   string
	Reason   string
	Baseline execx.Result
	Run      execx.Result
}

// Run applies a mutation, runs its test command, and restores the file.
func (w *Workspace) Run(ctx context.Context, runner execx.Runner, m spec.Mutation) (Result, error) {
	base := w.Baseline(ctx, runner, m.Test, m.Timeout())
	result := Result{Mutation: m, Baseline: base}
	if base.ExitCode != 0 || base.TimedOut || base.StartErr != "" {
		result.Status = Invalid
		result.Reason = "baseline test command does not pass on the unmodified copy"
		return result, nil
	}

	path := filepath.Join(w.Dir, filepath.FromSlash(m.File))
	original, err := os.ReadFile(path)
	if err != nil {
		return result, fmt.Errorf("read %s: %w", m.File, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return result, fmt.Errorf("stat %s: %w", m.File, err)
	}
	updated, err := apply(original, m)
	if err != nil {
		result.Status = Invalid
		result.Reason = err.Error()
		return result, nil
	}

	restored := false
	restore := func() error {
		if restored {
			return nil
		}
		restored = true
		return os.WriteFile(path, original, info.Mode().Perm())
	}
	defer func() {
		_ = restore()
	}()

	if err := os.WriteFile(path, updated, info.Mode().Perm()); err != nil {
		return result, fmt.Errorf("write %s: %w", m.File, err)
	}
	result.Run = runner.Run(ctx, w.Dir, m.Test, m.Timeout())
	if err := restore(); err != nil {
		return result, fmt.Errorf("restore %s: %w", m.File, err)
	}

	switch {
	case result.Run.TimedOut:
		result.Status = Invalid
		result.Reason = "mutant test timed out, so the test neither passed nor failed"
	case result.Run.StartErr != "":
		result.Status = Invalid
		result.Reason = "mutant test failed to start: " + result.Run.StartErr
	case containsBuildFailure(result.Run.Combined()):
		result.Status = Invalid
		result.Reason = "mutant did not compile, so it proves nothing about the test"
	case result.Run.ExitCode == 0:
		result.Status = Survived
		result.Reason = "tests passed with the mutation in place"
	default:
		result.Status = Killed
		result.Reason = "tests failed with the mutation in place"
	}
	return result, nil
}

// CheckTarget verifies that a mutation matches exactly one site without
// writing anything. It catches a stale spec before a long run.
func CheckTarget(moduleDir string, m spec.Mutation) error {
	data, err := os.ReadFile(filepath.Join(moduleDir, filepath.FromSlash(m.File)))
	if err != nil {
		return fmt.Errorf("read %s: %w", m.File, err)
	}
	_, err = apply(data, m)
	return err
}

// apply replaces exactly one occurrence. CRLF files are supported by translating
// the mutation's LF line endings before matching.
func apply(original []byte, m spec.Mutation) ([]byte, error) {
	text := string(original)
	find, replace := m.Find, m.Replace
	if strings.Contains(text, "\r\n") {
		find = strings.ReplaceAll(find, "\n", "\r\n")
		replace = strings.ReplaceAll(replace, "\n", "\r\n")
	}
	if count := strings.Count(text, find); count != 1 {
		return nil, fmt.Errorf("%s: mutation target occurs %d times, want exactly 1", m.File, count)
	}
	return []byte(strings.Replace(text, find, replace, 1)), nil
}

func containsBuildFailure(output string) bool {
	for _, marker := range []string{"[build failed]", "[setup failed]", "build constraints exclude all Go files"} {
		if strings.Contains(output, marker) {
			return true
		}
	}
	return false
}

// copyTree copies regular files and directories, skipping Git metadata and IDE
// state. Symlinks are skipped: a mutation can never edit them, and following
// them would escape the workspace.
func copyTree(source, target string) error {
	return filepath.WalkDir(source, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		if relative == "." {
			return os.MkdirAll(target, 0o755)
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", ".idea", "node_modules":
				return fs.SkipDir
			}
			return os.MkdirAll(filepath.Join(target, relative), 0o755)
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		return copyFile(path, filepath.Join(target, relative), info.Mode().Perm())
	})
}

func copyFile(source, target string, mode fs.FileMode) error {
	sourceFile, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() { _ = sourceFile.Close() }()
	targetFile, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(targetFile, sourceFile); err != nil {
		_ = targetFile.Close()
		return err
	}
	return targetFile.Close()
}
