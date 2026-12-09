// Command trustlab runs a claim specification and writes an evidence manifest
// that a reviewer can re-check without trusting the run that produced it.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/chenjpu/trustlab/internal/evidence"
	"github.com/chenjpu/trustlab/internal/execx"
	"github.com/chenjpu/trustlab/internal/gates"
	"github.com/chenjpu/trustlab/internal/mutation"
	"github.com/chenjpu/trustlab/internal/sourcehash"
	"github.com/chenjpu/trustlab/internal/spec"
)

const version = "0.1.0"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "trustlab:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		usage()
		return errors.New("a command is required")
	}
	switch args[0] {
	case "run":
		return runEvidence(ctx, args[1:])
	case "verify":
		return verifyEvidence(ctx, args[1:])
	case "check":
		return checkSpec(args[1:])
	case "score":
		return scoreEvidence(args[1:])
	case "version":
		fmt.Printf("trustlab %s\n", version)
		return nil
	case "help", "-h", "--help":
		usage()
		return nil
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `trustlab - executable evidence for software claims

Usage:
  trustlab run    -spec <file> [-out <dir>] [-skip-mutation] [-keep]
  trustlab verify -manifest <file> [-spec <file>]
  trustlab check  -spec <file>
  trustlab score  [-dir <evidence dir>] [-max-rate <0..1>]
  trustlab version

"run" executes every gate and mutation, writes manifest.json plus report.md,
and exits non-zero unless every claim passed with fresh evidence. "verify"
recomputes the source and spec anchors and checks every log digest. "check"
validates that every mutation still matches exactly one site. "score" prints
the mutation escape rate of every recorded run and can fail the latest one
against a ceiling.
`)
}

func runEvidence(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	specPath := flags.String("spec", "trustlab.json", "specification file")
	outDir := flags.String("out", "evidence", "evidence output directory")
	skipMutation := flags.Bool("skip-mutation", false, "skip mutation evidence (produces a partial verdict)")
	keep := flags.Bool("keep", false, "keep the mutation workspace for inspection")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	started := time.Now()
	loaded, err := spec.Load(*specPath)
	if err != nil {
		return err
	}
	absoluteSpec, err := filepath.Abs(*specPath)
	if err != nil {
		return err
	}
	specDigest := loaded.Anchor()
	absoluteOut, err := filepath.Abs(*outDir)
	if err != nil {
		return err
	}
	runner := execx.Runner{Kind: loaded.Runner.Kind, Distro: loaded.Runner.Distro, Env: loaded.Runner.Env}

	snapshot, err := sourcehash.Take(ctx, loaded.ModuleDir)
	if err != nil {
		return fmt.Errorf("snapshot subject: %w", err)
	}
	if snapshot.Commit == "" {
		fmt.Fprintln(os.Stderr, "warning: subject is not a Git repository; the run cannot be reproduced from a commit")
	}
	if snapshot.Dirty {
		fmt.Fprintf(os.Stderr, "warning: subject has %d uncommitted change(s); the source anchor covers the working tree\n", len(snapshot.DirtyPaths))
	}

	// Fail before spending minutes on gates if a mutation no longer matches its
	// target: a stale find string would otherwise surface as a late invalid.
	if !*skipMutation {
		for _, mutant := range loaded.Mutations {
			if err := mutation.CheckTarget(loaded.ModuleDir, mutant); err != nil {
				return fmt.Errorf("mutation %s is stale: %w", mutant.ID, err)
			}
		}
	}

	runDir := filepath.Join(absoluteOut, runName(snapshot))
	if err := os.MkdirAll(filepath.Join(runDir, "logs"), 0o755); err != nil {
		return fmt.Errorf("create evidence directory: %w", err)
	}

	w := &writer{dir: runDir}
	probes := runProbes(ctx, runner, loaded)
	gateRecords, err := runGates(ctx, runner, loaded, w)
	if err != nil {
		return err
	}
	mutationRecords, err := runMutations(ctx, runner, loaded, w, *skipMutation, *keep)
	if err != nil {
		return err
	}

	manifest := evidence.Build(evidence.Input{
		Spec:             loaded,
		SpecPath:         portablePath(absoluteSpec),
		SpecSHA256:       specDigest,
		ToolVersion:      version,
		GeneratedAt:      started,
		Duration:         time.Since(started),
		Subject:          portableSubject(snapshot),
		Probes:           probes,
		Support:          loaded.Support(),
		Gates:            gateRecords,
		Mutations:        mutationRecords,
		MutationsSkipped: *skipMutation,
	})
	manifestPath, reportPath, err := evidence.Write(runDir, manifest)
	if err != nil {
		return fmt.Errorf("write evidence: %w", err)
	}

	printSummary(manifest)
	fmt.Printf("manifest: %s\nreport:   %s\n", manifestPath, reportPath)
	if manifest.Verdict != evidence.VerdictPass {
		return fmt.Errorf("evidence not accepted: verdict=%s", manifest.Verdict)
	}
	return nil
}

func runProbes(ctx context.Context, runner execx.Runner, loaded *spec.Spec) []evidence.ProbeRecord {
	records := make([]evidence.ProbeRecord, 0, len(loaded.Probes))
	for _, probe := range loaded.Probes {
		fmt.Fprintf(os.Stderr, "[probe] %-12s %s\n", probe.Name, probe.Command)
		run := runner.Run(ctx, loaded.ModuleDir, probe.Command, probe.Timeout())
		records = append(records, evidence.ProbeRecord{
			Name:       probe.Name,
			Command:    probe.Command,
			ExitCode:   run.ExitCode,
			DurationMS: run.Duration.Milliseconds(),
			OutputTail: evidence.Tail(strings.TrimSpace(run.Combined()), 800),
		})
	}
	return records
}

func runGates(ctx context.Context, runner execx.Runner, loaded *spec.Spec, w *writer) ([]evidence.GateRecord, error) {
	records := make([]evidence.GateRecord, 0, len(loaded.Gates))
	for _, gate := range loaded.Gates {
		label := "[gate]"
		if gate.Observe {
			label = "[observe]"
		}
		fmt.Fprintf(os.Stderr, "%s %-14s %s\n", label, gate.ID, gate.Command)
		result := gates.Run(ctx, runner, loaded.ModuleDir, gate)
		logRelative := filepath.ToSlash(filepath.Join("logs", "gate-"+evidence.SanitizeID(gate.ID)+".log"))
		_, digest, logErr := w.write(logRelative, commandLog(result.Run))
		if logErr != nil {
			return nil, fmt.Errorf("write gate log: %w", logErr)
		}
		record := evidence.GateRecord{
			ID:         gate.ID,
			Claim:      gate.Claim,
			Observe:    gate.Observe,
			Command:    gate.Command,
			ExitCode:   result.Run.ExitCode,
			Passed:     result.Passed,
			TimedOut:   result.Run.TimedOut,
			Failures:   result.Failures,
			DurationMS: result.Run.Duration.Milliseconds(),
			Log:        logRelative,
			LogSHA256:  digest,
			OutputTail: evidence.Tail(strings.TrimSpace(result.Run.Combined()), 1200),
		}
		if !result.Passed {
			if gate.Observe {
				fmt.Fprintf(os.Stderr, "%s %s did not match its expectation: %s\n", label, gate.ID, strings.Join(result.Failures, "; "))
			} else {
				fmt.Fprintf(os.Stderr, "%s %s FAILED: %s\n", label, gate.ID, strings.Join(result.Failures, "; "))
			}
		}
		records = append(records, record)
	}
	return records, nil
}

func runMutations(ctx context.Context, runner execx.Runner, loaded *spec.Spec, w *writer, skip, keep bool) ([]evidence.MutationRecord, error) {
	if skip {
		if len(loaded.Mutations) > 0 {
			fmt.Fprintln(os.Stderr, "[mutant] skipped; the verdict will be partial")
		}
		return nil, nil
	}
	if len(loaded.Mutations) == 0 {
		return nil, nil
	}
	workspace, err := mutation.NewWorkspace(ctx, loaded.ModuleDir, keep)
	if err != nil {
		return nil, err
	}
	defer func() { _ = workspace.Close() }()

	records := make([]evidence.MutationRecord, 0, len(loaded.Mutations))
	for _, mutant := range loaded.Mutations {
		fmt.Fprintf(os.Stderr, "[mutant] %-22s %s\n", mutant.ID, mutant.Description)
		result, err := workspace.Run(ctx, runner, mutant)
		if err != nil {
			return nil, fmt.Errorf("mutation %s: %w", mutant.ID, err)
		}
		logRelative := filepath.ToSlash(filepath.Join("logs", "mutation-"+evidence.SanitizeID(mutant.ID)+".log"))
		_, digest, err := w.write(logRelative, mutationLog(result))
		if err != nil {
			return nil, err
		}
		baseline := "passed"
		if result.Baseline.ExitCode != 0 || result.Baseline.TimedOut || result.Baseline.StartErr != "" {
			baseline = "failed"
		}
		records = append(records, evidence.MutationRecord{
			ID:          mutant.ID,
			Claim:       mutant.Claim,
			File:        mutant.File,
			Description: mutant.Description,
			Status:      result.Status,
			Reason:      result.Reason,
			Test:        mutant.Test,
			Baseline:    baseline,
			ExitCode:    result.Run.ExitCode,
			DurationMS:  result.Run.Duration.Milliseconds(),
			Log:         logRelative,
			LogSHA256:   digest,
			OutputTail:  evidence.Tail(strings.TrimSpace(result.Run.Combined()), 1200),
		})
		switch result.Status {
		case mutation.Killed:
			fmt.Fprintf(os.Stderr, "[mutant] %-22s killed\n", mutant.ID)
		default:
			fmt.Fprintf(os.Stderr, "[mutant] %-22s %s: %s\n", mutant.ID, result.Status, result.Reason)
		}
	}
	return records, nil
}

func checkSpec(args []string) error {
	flags := flag.NewFlagSet("check", flag.ContinueOnError)
	specPath := flags.String("spec", "trustlab.json", "specification file")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	loaded, err := spec.Load(*specPath)
	if err != nil {
		return err
	}
	var problems []string
	for _, mutant := range loaded.Mutations {
		if err := mutation.CheckTarget(loaded.ModuleDir, mutant); err != nil {
			problems = append(problems, fmt.Sprintf("mutation %s: %v", mutant.ID, err))
			continue
		}
		fmt.Printf("ok %s\n", mutant.ID)
	}
	if len(problems) > 0 {
		for _, problem := range problems {
			fmt.Fprintln(os.Stderr, "problem:", problem)
		}
		return errors.New("spec has stale mutations")
	}
	fmt.Printf("%d gate(s), %d mutation(s), %d claim(s) OK\n", len(loaded.Gates), len(loaded.Mutations), len(loaded.Claims))
	if policy := loaded.MutationPolicy; policy != nil {
		fmt.Printf("mutation policy: max_escape_rate=%v, min_valid_mutants=%d, known_survivors=%d\n",
			policy.MaxEscapeRate, policy.MinValidMutants, len(policy.KnownSurvivors))
	}
	return nil
}

func verifyEvidence(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("verify", flag.ContinueOnError)
	manifestPath := flags.String("manifest", "", "manifest.json to verify")
	specPath := flags.String("spec", "trustlab.json", "specification file")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *manifestPath == "" {
		return errors.New("-manifest is required")
	}
	absoluteManifest, err := filepath.Abs(*manifestPath)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(absoluteManifest)
	if err != nil {
		return err
	}
	var manifest evidence.Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return fmt.Errorf("parse manifest: %w", err)
	}
	loaded, err := spec.Load(*specPath)
	if err != nil {
		return err
	}
	snapshot, err := sourcehash.Take(ctx, loaded.ModuleDir)
	if err != nil {
		return err
	}
	specDigest := loaded.Anchor()

	var problems []string
	if manifest.Schema != 1 && manifest.Schema != evidence.ManifestSchema {
		problems = append(problems, fmt.Sprintf("manifest schema = %d, want 1 or %d", manifest.Schema, evidence.ManifestSchema))
	}
	if manifest.Verdict != evidence.VerdictPass {
		problems = append(problems, fmt.Sprintf("manifest verdict = %s", manifest.Verdict))
	}
	if len(manifest.PolicyViolations) > 0 {
		problems = append(problems, fmt.Sprintf("manifest records %d policy violation(s) but claims a passing verdict", len(manifest.PolicyViolations)))
	}
	if snapshot.SHA256 != manifest.Subject.SHA256 {
		problems = append(problems, "source anchor changed: the working tree is not the tree this evidence describes")
	}
	if manifest.Subject.Commit != "" && snapshot.Commit != manifest.Subject.Commit {
		problems = append(problems, fmt.Sprintf("commit changed: manifest %s, working tree %s", shortCommit(manifest.Subject.Commit), shortCommit(snapshot.Commit)))
	}
	if specDigest != manifest.SpecSHA256 {
		problems = append(problems, "spec anchor changed: the current spec is not the spec this evidence describes")
	}
	if supportProblems := verifySupport(&manifest, loaded); len(supportProblems) > 0 {
		problems = append(problems, supportProblems...)
	}
	if len(manifest.Gates) != len(loaded.Gates) {
		problems = append(problems, fmt.Sprintf("manifest records %d gate(s), the spec declares %d", len(manifest.Gates), len(loaded.Gates)))
	}
	if len(manifest.Mutations) != len(loaded.Mutations) {
		problems = append(problems, fmt.Sprintf("manifest records %d mutation(s), the spec declares %d", len(manifest.Mutations), len(loaded.Mutations)))
	}
	if len(manifest.Claims) != len(loaded.Claims) {
		problems = append(problems, fmt.Sprintf("manifest records %d claim(s), the spec declares %d", len(manifest.Claims), len(loaded.Claims)))
	}
	for _, claim := range manifest.Claims {
		if claim.Status != evidence.ClaimPass {
			problems = append(problems, fmt.Sprintf("claim %s is %s", claim.ID, claim.Status))
		}
	}
	// Re-check the records a claim status is derived from, so editing only the
	// claim table cannot turn a failed run into a passing manifest.
	for _, gate := range manifest.Gates {
		if !gate.Observe && !gate.Passed {
			problems = append(problems, fmt.Sprintf("gate %s did not pass but is recorded in a passing manifest", gate.ID))
		}
	}
	for _, mutant := range manifest.Mutations {
		if mutant.Status == mutation.Killed {
			continue
		}
		if mutant.Status == mutation.Survived {
			if _, registered := loaded.SurvivesByDesign(mutant.ID); registered {
				continue
			}
		}
		problems = append(problems, fmt.Sprintf("mutation %s is %s but is recorded in a passing manifest", mutant.ID, mutant.Status))
	}
	// Recompute the escape-rate table from the records, so editing only the
	// summary cannot hide a survivor. Schema 1 manifests predate the budget and
	// have no fields to compare.
	if manifest.Schema >= 2 {
		problems = append(problems, verifyEscape(&manifest, loaded)...)
	}
	problems = append(problems, evidence.VerifyLogs(filepath.Dir(absoluteManifest), &manifest)...)

	if len(problems) > 0 {
		for _, problem := range problems {
			fmt.Fprintln(os.Stderr, "problem:", problem)
		}
		return fmt.Errorf("evidence is not fresh or not passing")
	}
	fmt.Printf("manifest: %s\nverdict:  %s\ncommit:   %s\nsource:   sha256:%s\nspec:     sha256:%s\nlogs:     %d digests match\n",
		absoluteManifest,
		manifest.Verdict,
		shortCommit(manifest.Subject.Commit),
		manifest.Subject.SHA256,
		manifest.SpecSHA256,
		len(manifest.Gates)+len(manifest.Mutations),
	)
	fmt.Println("OK: evidence is fresh and every claim passed")
	return nil
}

// scoreRow is one recorded run in the escape-rate trend.
type scoreRow struct {
	when     time.Time
	commit   string
	verdict  string
	valid    int
	killed   int
	survived int
	rate     float64
	budget   float64
}

// scoreEvidence prints the mutation escape rate of every manifest under dir and
// optionally fails when the latest run is over a ceiling. It reads manifests
// only; it does not re-run anything, so it is safe in a CI summary step.
func scoreEvidence(args []string) error {
	flags := flag.NewFlagSet("score", flag.ContinueOnError)
	dir := flags.String("dir", "evidence", "evidence directory to scan")
	maxRate := flags.Float64("max-rate", -1, "fail when the latest run's escape rate exceeds this value")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *maxRate != -1 && (*maxRate < 0 || *maxRate > 1) {
		return fmt.Errorf("-max-rate = %v, want a value in [0, 1] or -1 to disable", *maxRate)
	}
	entries, err := os.ReadDir(*dir)
	if err != nil {
		return fmt.Errorf("read evidence directory: %w", err)
	}
	var rows []scoreRow
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(*dir, entry.Name(), "manifest.json"))
		if err != nil {
			continue
		}
		var manifest evidence.Manifest
		if err := json.Unmarshal(data, &manifest); err != nil {
			fmt.Fprintf(os.Stderr, "warning: %s: %v\n", entry.Name(), err)
			continue
		}
		valid := manifest.Summary.MutationsValid
		if valid == 0 && manifest.Summary.MutationsKilled+manifest.Summary.MutationsSurvive > 0 {
			// Schema 1 manifests predate mutations_valid; derive it from counts.
			valid = manifest.Summary.MutationsKilled + manifest.Summary.MutationsSurvive
		}
		rate := manifest.Summary.EscapeRate
		if valid > 0 {
			rate = float64(manifest.Summary.MutationsSurvive) / float64(valid)
		}
		rows = append(rows, scoreRow{
			when:     manifest.GeneratedAt,
			commit:   shortCommit(manifest.Subject.Commit),
			verdict:  manifest.Verdict,
			valid:    valid,
			killed:   manifest.Summary.MutationsKilled,
			survived: manifest.Summary.MutationsSurvive,
			rate:     rate,
			budget:   manifest.Summary.EscapeBudget,
		})
	}
	if len(rows) == 0 {
		return fmt.Errorf("no manifests under %s", *dir)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].when.Before(rows[j].when) })

	fmt.Printf("%-20s  %-12s  %-7s  %5s  %6s  %8s  %8s  %6s\n",
		"when", "commit", "verdict", "valid", "killed", "survived", "escape", "budget")
	for _, row := range rows {
		fmt.Printf("%-20s  %-12s  %-7s  %5d  %6d  %8d  %8.4f  %6.4f\n",
			row.when.UTC().Format("2006-01-02T15:04:05Z"),
			row.commit, row.verdict, row.valid, row.killed, row.survived, row.rate, row.budget)
	}
	if *maxRate >= 0 {
		latest := rows[len(rows)-1]
		if latest.rate > *maxRate {
			return fmt.Errorf("latest escape rate %v exceeds the ceiling %v", latest.rate, *maxRate)
		}
	}
	return nil
}

// verifyEscape recomputes the escape-rate summary from the mutation records and
// checks it against both the recorded summary and the current spec policy. The
// manifest is not self-signed, so a doctored summary must not pass verify.
func verifyEscape(manifest *evidence.Manifest, loaded *spec.Spec) []string {
	var problems []string
	killed, survived := 0, 0
	registered := 0
	for _, mutant := range manifest.Mutations {
		switch mutant.Status {
		case mutation.Killed:
			killed++
		case mutation.Survived:
			survived++
			if _, ok := loaded.SurvivesByDesign(mutant.ID); ok {
				registered++
			}
		}
	}
	valid := killed + survived
	rate := 0.0
	if valid > 0 {
		rate = float64(survived) / float64(valid)
	}
	policy := loaded.Policy()
	switch {
	case manifest.Summary.MutationsValid != valid:
		problems = append(problems, fmt.Sprintf("summary mutations_valid = %d, records give %d", manifest.Summary.MutationsValid, valid))
	case manifest.Summary.MutationsSurvive != survived:
		problems = append(problems, fmt.Sprintf("summary mutations_survived = %d, records give %d", manifest.Summary.MutationsSurvive, survived))
	case manifest.Summary.EscapeRate != rate:
		problems = append(problems, fmt.Sprintf("summary escape_rate = %v, records give %v", manifest.Summary.EscapeRate, rate))
	case manifest.Summary.EscapeBudget != policy.MaxEscapeRate:
		problems = append(problems, fmt.Sprintf("summary escape_budget = %v, spec policy gives %v", manifest.Summary.EscapeBudget, policy.MaxEscapeRate))
	case manifest.Summary.KnownSurvivors != registered:
		problems = append(problems, fmt.Sprintf("summary known_survivors = %d, records give %d", manifest.Summary.KnownSurvivors, registered))
	}
	if len(manifest.Survivors) != survived {
		problems = append(problems, fmt.Sprintf("manifest lists %d survivor(s), records give %d", len(manifest.Survivors), survived))
	}
	// The survivor table is the human-readable half of the budget. Check it
	// against the records too, so a doctored table cannot change who is listed
	// as registered while the summary still adds up.
	recorded := make(map[string]bool, survived)
	for _, mutant := range manifest.Mutations {
		if mutant.Status == mutation.Survived {
			recorded[mutant.ID] = true
		}
	}
	listed := make(map[string]bool, len(manifest.Survivors))
	for _, survivor := range manifest.Survivors {
		if !recorded[survivor.ID] {
			problems = append(problems, fmt.Sprintf("survivor table names %s, which no mutation record reports as survived", survivor.ID))
			continue
		}
		if listed[survivor.ID] {
			problems = append(problems, fmt.Sprintf("survivor table lists %s twice", survivor.ID))
		}
		listed[survivor.ID] = true
		_, isRegistered := loaded.SurvivesByDesign(survivor.ID)
		if survivor.Registered != isRegistered {
			problems = append(problems, fmt.Sprintf("survivor %s is recorded as registered=%t, the spec says %t", survivor.ID, survivor.Registered, isRegistered))
		}
	}
	if rate > policy.MaxEscapeRate {
		problems = append(problems, fmt.Sprintf("escape rate %v exceeds the spec budget %v", rate, policy.MaxEscapeRate))
	}
	if policy.MinValidMutants > 0 && valid < policy.MinValidMutants {
		problems = append(problems, fmt.Sprintf("%d valid mutant(s), the spec requires at least %d", valid, policy.MinValidMutants))
	}
	return problems
}

// verifySupport checks the support-file table, so a manifest names the same
// scripts the current spec resolves and hashes. The anchor check already covers
// their bytes; this check makes a mismatch readable.
func verifySupport(manifest *evidence.Manifest, loaded *spec.Spec) []string {
	want := loaded.Support()
	if len(manifest.Support) != len(want) {
		return []string{fmt.Sprintf("manifest records %d support file(s), the spec declares %d", len(manifest.Support), len(want))}
	}
	var problems []string
	for index := range want {
		got := manifest.Support[index]
		if got.Path != want[index].Path || got.SHA256 != want[index].SHA256 {
			problems = append(problems, fmt.Sprintf("support file %q changed: manifest %s, current %s", want[index].Path, got.SHA256, want[index].SHA256))
		}
	}
	return problems
}

func printSummary(manifest *evidence.Manifest) {
	summary := manifest.Summary
	fmt.Printf("\nverdict: %s\n", manifest.Verdict)
	fmt.Printf("claims:  %d/%d passed (%d failed, %d unverified, %d incomplete)\n",
		summary.ClaimsPassed, summary.Claims, summary.ClaimsFailed, summary.ClaimsUnverified, summary.ClaimsIncomplete)
	fmt.Printf("gates:   %d/%d passed", summary.GatesPassed, summary.Gates)
	if summary.Observations > 0 {
		fmt.Printf("; observations: %d/%d passed", summary.Observed, summary.Observations)
	}
	fmt.Println()
	if summary.Mutations > 0 {
		fmt.Printf("mutants: %d killed, %d survived, %d invalid\n",
			summary.MutationsKilled, summary.MutationsSurvive, summary.MutationsInvalid)
		fmt.Printf("escape:  %.4f (%d/%d valid), budget %.4f\n",
			summary.EscapeRate, summary.MutationsSurvive, summary.MutationsValid, summary.EscapeBudget)
	}
	if manifest.Subject.Dirty {
		fmt.Println("warning: evidence describes a dirty working tree")
	}
	for _, violation := range manifest.PolicyViolations {
		fmt.Println("policy: ", violation)
	}
}

type writer struct {
	dir string
}

func (w *writer) write(relative, content string) (string, string, error) {
	path := filepath.Join(w.dir, filepath.FromSlash(relative))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		return "", "", err
	}
	digest, err := evidence.DigestFile(path)
	if err != nil {
		return "", "", err
	}
	return path, digest, nil
}

func commandLog(run execx.Result) string {
	return fmt.Sprintf("$ %s\n\ncwd: %s\nexit_code: %d\nduration: %s\ntimed_out: %t\n\n--- stdout ---\n%s\n--- stderr ---\n%s\n",
		run.Command, run.Dir, run.ExitCode, run.Duration, run.TimedOut, run.Stdout, run.Stderr)
}

func mutationLog(result mutation.Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "mutation: %s\nfile: %s\nstatus: %s\nreason: %s\ntest: %s\n\n--- baseline (unmodified) ---\n%s\n--- mutant ---\n%s\n",
		result.Mutation.ID,
		result.Mutation.File,
		result.Status,
		result.Reason,
		result.Mutation.Test,
		commandLog(result.Baseline),
		commandLog(result.Run),
	)
	return b.String()
}

func runName(snapshot sourcehash.Snapshot) string {
	name := time.Now().UTC().Format("20060102T150405Z") + "-"
	if snapshot.Commit == "" {
		name += "nogit"
	} else {
		name += shortCommit(snapshot.Commit)
	}
	if snapshot.Dirty {
		name += "-dirty"
	}
	return name
}

func shortCommit(commit string) string {
	if len(commit) >= 12 {
		return commit[:12]
	}
	if commit == "" {
		return "<no commit>"
	}
	return commit
}

// portablePath renders a path for the manifest relative to the working
// directory. Absolute paths embed the machine layout into published evidence,
// so only a path on another volume stays absolute.
func portablePath(path string) string {
	workdir, err := os.Getwd()
	if err != nil {
		return path
	}
	relative, err := filepath.Rel(workdir, path)
	if err != nil {
		return path
	}
	return filepath.ToSlash(relative)
}

// portableSubject replaces the subject directory with the portable form, so a
// published manifest does not name the absolute location of the checkout.
func portableSubject(snapshot sourcehash.Snapshot) sourcehash.Snapshot {
	snapshot.Dir = portablePath(snapshot.Dir)
	return snapshot
}
