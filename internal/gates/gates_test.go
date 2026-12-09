package gates_test

import (
	"testing"

	"github.com/chenjpu/trustlab/internal/execx"
	"github.com/chenjpu/trustlab/internal/gates"
	"github.com/chenjpu/trustlab/internal/spec"
)

func intPointer(value int) *int { return &value }

func run(exit int, stdout, stderr string) execx.Result {
	return execx.Result{ExitCode: exit, Stdout: stdout, Stderr: stderr}
}

func TestEvaluate(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		expect   spec.Expect
		result   execx.Result
		passed   bool
		failures int
	}{
		{
			name:   "default exit zero",
			expect: spec.Expect{ExitCode: intPointer(0)},
			result: run(0, "", ""),
			passed: true,
		},
		{
			name:     "wrong exit",
			expect:   spec.Expect{ExitCode: intPointer(0)},
			result:   run(1, "", ""),
			passed:   false,
			failures: 1,
		},
		{
			name:     "stdout must be empty",
			expect:   spec.Expect{ExitCode: intPointer(0), StdoutEmpty: true},
			result:   run(0, "noise", ""),
			passed:   false,
			failures: 1,
		},
		{
			name:   "stdout contains",
			expect: spec.Expect{ExitCode: intPointer(0), StdoutContains: "0 issues."},
			result: run(0, "0 issues.", ""),
			passed: true,
		},
		{
			name:     "stdout missing",
			expect:   spec.Expect{ExitCode: intPointer(0), StdoutContains: "0 issues."},
			result:   run(0, "1 issue.", ""),
			passed:   false,
			failures: 1,
		},
		{
			name:   "output contains stderr",
			expect: spec.Expect{ExitCode: intPointer(0), OutputContains: "No vulnerabilities found."},
			result: run(0, "", "No vulnerabilities found."),
			passed: true,
		},
		{
			name:   "forbidden output absent",
			expect: spec.Expect{ExitCode: intPointer(0), OutputExcludes: []string{"no tests to run"}},
			result: run(0, "ok  \tgithub.com/chenjpu/connectnats\t0.008s", ""),
			passed: true,
		},
		{
			name:     "forbidden output present",
			expect:   spec.Expect{ExitCode: intPointer(0), OutputExcludes: []string{"no tests to run"}},
			result:   run(0, "ok  \tgithub.com/chenjpu/connectnats\t0.008s [no tests to run]", ""),
			passed:   false,
			failures: 1,
		},
		{
			name:     "timeout is a failure",
			expect:   spec.Expect{ExitCode: intPointer(0)},
			result:   execx.Result{ExitCode: -1, TimedOut: true},
			passed:   false,
			failures: 2,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			passed, failures := gates.Evaluate(testCase.expect, testCase.result)
			if passed != testCase.passed {
				t.Fatalf("passed = %t, want %t (failures: %v)", passed, testCase.passed, failures)
			}
			if len(failures) != testCase.failures {
				t.Fatalf("failures = %v, want %d", failures, testCase.failures)
			}
		})
	}
}
