// Package execx runs evidence commands either on the local host or inside a
// WSL distribution. The runner is deliberately small: it records the exact
// command, exit code, output, and duration so a report can point at what ran.
package execx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Runner describes where commands execute.
type Runner struct {
	// Kind is "local" (or empty) or "wsl".
	Kind string
	// Distro is the WSL distribution name when Kind is "wsl".
	Distro string
	// Env is exported before the command runs. For WSL, values are exported by
	// the login shell, not inherited from the Windows process.
	Env map[string]string
}

// Result is one completed command. A timeout or a failure to start is recorded
// in the Result instead of being returned as an error, because evidence must
// show the failure, not an empty report.
type Result struct {
	Command  string        `json:"command"`
	Dir      string        `json:"dir"`
	ExitCode int           `json:"exit_code"`
	Stdout   string        `json:"stdout,omitempty"`
	Stderr   string        `json:"stderr,omitempty"`
	Duration time.Duration `json:"duration"`
	TimedOut bool          `json:"timed_out,omitempty"`
	StartErr string        `json:"start_error,omitempty"`
}

// Combined returns stdout and stderr in a stable order.
func (r Result) Combined() string {
	switch {
	case r.Stdout == "":
		return r.Stderr
	case r.Stderr == "":
		return r.Stdout
	default:
		return r.Stdout + "\n" + r.Stderr
	}
}

// Run executes command with a timeout. It never returns an error: a command
// that cannot start is still a result and must appear in the evidence.
func (r Runner) Run(ctx context.Context, dir, command string, timeout time.Duration) Result {
	start := time.Now()
	name, args, err := r.command(dir, command)
	if err != nil {
		return Result{
			Command:  command,
			Dir:      dir,
			ExitCode: -1,
			StartErr: err.Error(),
			Duration: time.Since(start),
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, name, args...)
	cmd.Dir = dir
	cmd.Env = mergeEnv(r.Env)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = 5 * time.Second

	runErr := cmd.Run()
	result := Result{
		Command:  command,
		Dir:      dir,
		Stdout:   strings.ToValidUTF8(stdout.String(), "\uFFFD"),
		Stderr:   strings.ToValidUTF8(stderr.String(), "\uFFFD"),
		Duration: time.Since(start),
	}
	if runCtx.Err() == context.DeadlineExceeded {
		result.ExitCode = -1
		result.TimedOut = true
		return result
	}
	if runErr == nil {
		return result
	}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		result.ExitCode = exitErr.ExitCode()
		return result
	}
	result.ExitCode = -1
	result.StartErr = runErr.Error()
	return result
}

// command builds the host command. WSL is driven through bash -lc so a login
// shell supplies PATH, while every spec-provided variable is exported
// explicitly to keep the command independent of the caller's shell state.
//
// WSL is entered with --exec on purpose. Without it, wsl.exe hands the whole
// command line to the distribution's default shell first, which expands $VAR,
// $$ and ${VAR:-x} while the spec environment is still unset, so a probe or gate
// containing a variable reference would silently see an empty value. --exec
// passes argv straight to bash and leaves expansion to the script itself.
func (r Runner) command(dir, command string) (string, []string, error) {
	switch r.Kind {
	case "", "local":
		if runtime.GOOS == "windows" {
			return "cmd.exe", []string{"/d", "/s", "/c", command}, nil
		}
		return "/bin/sh", []string{"-c", command}, nil
	case "wsl":
		if r.Distro == "" {
			return "", nil, fmt.Errorf("wsl runner requires a distro")
		}
		linuxDir, err := ToWSLPath(dir)
		if err != nil {
			return "", nil, err
		}
		var script strings.Builder
		script.WriteString("cd " + ShellQuote(linuxDir) + " || exit 1\n")
		keys := make([]string, 0, len(r.Env))
		for key := range r.Env {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			script.WriteString("export " + key + "=" + ShellQuote(r.Env[key]) + "\n")
		}
		script.WriteString(command)
		return "wsl.exe", []string{"-d", r.Distro, "--exec", "bash", "-lc", script.String()}, nil
	default:
		return "", nil, fmt.Errorf("unknown runner kind %q", r.Kind)
	}
}

// ShellQuote wraps s for a POSIX shell.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ToWSLPath maps a host path to the path WSL sees. Only local volumes are
// mapped; a path that is already absolute POSIX is returned unchanged.
func ToWSLPath(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("empty path")
	}
	if strings.HasPrefix(path, "/") {
		return filepath.ToSlash(path), nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	volume := filepath.VolumeName(abs)
	if len(volume) != 2 || volume[1] != ':' {
		return "", fmt.Errorf("cannot map %q to a WSL path", abs)
	}
	drive := strings.ToLower(volume[:1])
	rest := strings.TrimPrefix(abs[len(volume):], string(filepath.Separator))
	rest = strings.ReplaceAll(rest, `\`, "/")
	if rest == "" {
		return "/mnt/" + drive, nil
	}
	return "/mnt/" + drive + "/" + rest, nil
}

func mergeEnv(extra map[string]string) []string {
	values := make(map[string]string, len(os.Environ())+len(extra))
	order := make([]string, 0, len(os.Environ())+len(extra))
	for _, entry := range os.Environ() {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if _, seen := values[key]; !seen {
			order = append(order, key)
		}
		values[key] = value
	}
	for key, value := range extra {
		if _, seen := values[key]; !seen {
			order = append(order, key)
		}
		values[key] = value
	}
	sort.Strings(order)
	merged := make([]string, 0, len(order))
	for _, key := range order {
		merged = append(merged, key+"="+values[key])
	}
	return merged
}
