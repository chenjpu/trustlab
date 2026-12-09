// Package gates runs one command and evaluates its declared expectation. It
// never decides whether a claim is true; it only reports whether the command
// matched the expectation.
package gates

import (
	"context"
	"fmt"
	"strings"

	"github.com/chenjpu/trustlab/internal/execx"
	"github.com/chenjpu/trustlab/internal/spec"
)

// Result is one gate execution.
type Result struct {
	Gate     spec.Gate
	Run      execx.Result
	Passed   bool
	Failures []string
}

// Run executes a gate through the runner.
func Run(ctx context.Context, runner execx.Runner, moduleDir string, gate spec.Gate) Result {
	run := runner.Run(ctx, moduleDir, gate.Command, gate.Timeout())
	passed, failures := Evaluate(gate.Expect, run)
	return Result{Gate: gate, Run: run, Passed: passed, Failures: failures}
}

// Evaluate applies the expectation to a completed command.
func Evaluate(expect spec.Expect, run execx.Result) (bool, []string) {
	var failures []string
	wantExit := 0
	if expect.ExitCode != nil {
		wantExit = *expect.ExitCode
	}
	if run.TimedOut {
		failures = append(failures, "command timed out")
	}
	if run.StartErr != "" {
		failures = append(failures, "command failed to start: "+run.StartErr)
	}
	if run.ExitCode != wantExit {
		failures = append(failures, fmt.Sprintf("exit code = %d, want %d", run.ExitCode, wantExit))
	}
	if expect.StdoutEmpty && strings.TrimSpace(run.Stdout) != "" {
		failures = append(failures, "stdout is not empty")
	}
	if expect.StdoutContains != "" && !strings.Contains(run.Stdout, expect.StdoutContains) {
		failures = append(failures, fmt.Sprintf("stdout does not contain %q", expect.StdoutContains))
	}
	if expect.StderrContains != "" && !strings.Contains(run.Stderr, expect.StderrContains) {
		failures = append(failures, fmt.Sprintf("stderr does not contain %q", expect.StderrContains))
	}
	if expect.OutputContains != "" && !strings.Contains(run.Combined(), expect.OutputContains) {
		failures = append(failures, fmt.Sprintf("output does not contain %q", expect.OutputContains))
	}
	for _, excluded := range expect.OutputExcludes {
		if strings.Contains(run.Combined(), excluded) {
			failures = append(failures, fmt.Sprintf("output contains %q, which the gate forbids", excluded))
		}
	}
	return len(failures) == 0, failures
}
