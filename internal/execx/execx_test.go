package execx_test

import (
	"context"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/chenjpu/trustlab/internal/execx"
)

func TestToWSLPath(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		cases := map[string]string{
			`D:\projects\app`: `/mnt/d/projects/app`,
			`C:/Users/a b`:    `/mnt/c/Users/a b`,
			`D:\`:             `/mnt/d`,
		}
		for input, want := range cases {
			got, err := execx.ToWSLPath(input)
			if err != nil {
				t.Fatalf("ToWSLPath(%q): %v", input, err)
			}
			if got != want {
				t.Fatalf("ToWSLPath(%q) = %q, want %q", input, got, want)
			}
		}
	}
	if got, err := execx.ToWSLPath("/tmp/work"); err != nil || got != "/tmp/work" {
		t.Fatalf("ToWSLPath(/tmp/work) = %q, %v", got, err)
	}
}

func TestShellQuote(t *testing.T) {
	t.Parallel()
	if got, want := execx.ShellQuote("plain"), "'plain'"; got != want {
		t.Fatalf("ShellQuote(plain) = %q, want %q", got, want)
	}
	if got, want := execx.ShellQuote("a'b"), `'a'\''b'`; got != want {
		t.Fatalf("ShellQuote(a'b) = %q, want %q", got, want)
	}
}

func TestLocalRunnerRecordsResult(t *testing.T) {
	t.Parallel()
	runner := execx.Runner{}
	result := runner.Run(context.Background(), t.TempDir(), "echo trustlab", 30*time.Second)
	if result.ExitCode != 0 {
		t.Fatalf("exit code = %d, stderr = %q", result.ExitCode, result.Stderr)
	}
	if !strings.Contains(result.Stdout, "trustlab") {
		t.Fatalf("stdout = %q, want it to contain trustlab", result.Stdout)
	}
	if result.TimedOut || result.StartErr != "" {
		t.Fatalf("timedOut=%t startErr=%q, want a clean run", result.TimedOut, result.StartErr)
	}
}

func TestLocalRunnerKeepsFailure(t *testing.T) {
	t.Parallel()
	runner := execx.Runner{}
	command := "exit 3"
	if runtime.GOOS == "windows" {
		command = "exit /b 3"
	}
	result := runner.Run(context.Background(), t.TempDir(), command, 30*time.Second)
	if result.ExitCode != 3 {
		t.Fatalf("exit code = %d, want 3", result.ExitCode)
	}
	if result.StartErr != "" {
		t.Fatalf("start error: %s", result.StartErr)
	}
}

// TestWSLRunnerKeepsVariablesForTheScript guards the --exec flag: without it,
// wsl.exe routes the command line through the distribution shell, which expands
// $VAR before the spec environment is exported and quietly yields an empty
// value. A runner that reports "not-installed" for an installed tool is worse
// than one that fails loudly.
func TestWSLRunnerKeepsVariablesForTheScript(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the wsl runner only exists on Windows")
	}
	probe := exec.Command("wsl.exe", "-d", "Ubuntu", "--exec", "true")
	if err := probe.Run(); err != nil {
		t.Skipf("WSL distro Ubuntu is unavailable: %v", err)
	}
	runner := execx.Runner{
		Kind:   "wsl",
		Distro: "Ubuntu",
		Env:    map[string]string{"TRUSTLAB_WSL_SENTINEL": "kept"},
	}
	result := runner.Run(context.Background(), t.TempDir(), `echo "[$TRUSTLAB_WSL_SENTINEL]"`, 30*time.Second)
	if result.ExitCode != 0 {
		t.Fatalf("exit code = %d, stderr = %q", result.ExitCode, result.Stderr)
	}
	if got := strings.TrimSpace(result.Stdout); got != "[kept]" {
		t.Fatalf("stdout = %q, want [kept]: the WSL runner expanded $VAR before the script ran", got)
	}
}
