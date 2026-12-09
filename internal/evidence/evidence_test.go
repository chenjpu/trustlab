package evidence_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chenjpu/trustlab/internal/evidence"
	"github.com/chenjpu/trustlab/internal/mutation"
	"github.com/chenjpu/trustlab/internal/sourcehash"
	"github.com/chenjpu/trustlab/internal/spec"
)

func baseInput(loaded *spec.Spec) evidence.Input {
	return evidence.Input{
		Spec:        loaded,
		SpecPath:    "trustlab.json",
		SpecSHA256:  "spec-digest",
		ToolVersion: "test",
		GeneratedAt: time.Unix(1700000000, 0),
		Duration:    time.Second,
		Subject: sourcehash.Snapshot{
			Commit:       "0123456789abcdef",
			Branch:       "main",
			TrackedFiles: 3,
			Bytes:        42,
			SHA256:       "source-digest",
		},
	}
}

func TestBuildPassesOnlyWhenEveryClaimHasPassingEvidence(t *testing.T) {
	t.Parallel()
	loaded := &spec.Spec{
		Claims: []spec.Claim{{ID: "C1", Statement: "the thing holds"}},
		Gates:  []spec.Gate{{ID: "g1", Claim: "C1", Command: "true"}},
	}
	input := baseInput(loaded)
	input.Gates = []evidence.GateRecord{{ID: "g1", Claim: "C1", Passed: true}}
	manifest := evidence.Build(input)
	if manifest.Verdict != evidence.VerdictPass {
		t.Fatalf("verdict = %s, want pass", manifest.Verdict)
	}
	if manifest.Claims[0].Status != evidence.ClaimPass {
		t.Fatalf("claim status = %s, want pass", manifest.Claims[0].Status)
	}
}

func TestBuildFailsOnFailedGate(t *testing.T) {
	t.Parallel()
	loaded := &spec.Spec{
		Claims: []spec.Claim{{ID: "C1", Statement: "the thing holds"}},
		Gates:  []spec.Gate{{ID: "g1", Claim: "C1", Command: "false"}},
	}
	input := baseInput(loaded)
	input.Gates = []evidence.GateRecord{{ID: "g1", Claim: "C1", Passed: false}}
	manifest := evidence.Build(input)
	if manifest.Verdict != evidence.VerdictFail || manifest.Claims[0].Status != evidence.ClaimFail {
		t.Fatalf("verdict = %s, claim = %s, want fail/fail", manifest.Verdict, manifest.Claims[0].Status)
	}
}

func TestBuildTreatsMissingEvidenceAsUnverified(t *testing.T) {
	t.Parallel()
	loaded := &spec.Spec{Claims: []spec.Claim{{ID: "C1", Statement: "nothing proves this"}}}
	manifest := evidence.Build(baseInput(loaded))
	if manifest.Claims[0].Status != evidence.ClaimUnverified {
		t.Fatalf("claim status = %s, want unverified", manifest.Claims[0].Status)
	}
	if manifest.Verdict != evidence.VerdictFail {
		t.Fatalf("verdict = %s, want fail", manifest.Verdict)
	}
}

func TestBuildIsPartialWhenMutationsAreSkipped(t *testing.T) {
	t.Parallel()
	loaded := &spec.Spec{
		Claims:    []spec.Claim{{ID: "C1", Statement: "the thing holds"}},
		Gates:     []spec.Gate{{ID: "g1", Claim: "C1", Command: "true"}},
		Mutations: []spec.Mutation{{ID: "m1", Claim: "C1", File: "x.go", Find: "a", Replace: "b", Test: "true"}},
	}
	input := baseInput(loaded)
	input.Gates = []evidence.GateRecord{{ID: "g1", Claim: "C1", Passed: true}}
	input.MutationsSkipped = true
	manifest := evidence.Build(input)
	if manifest.Verdict != evidence.VerdictPartial {
		t.Fatalf("verdict = %s, want partial", manifest.Verdict)
	}
	if manifest.Claims[0].Status != evidence.ClaimIncomplete {
		t.Fatalf("claim status = %s, want incomplete", manifest.Claims[0].Status)
	}
}

func TestBuildFailsWhenMutantSurvives(t *testing.T) {
	t.Parallel()
	loaded := &spec.Spec{
		Claims:    []spec.Claim{{ID: "C1", Statement: "the thing holds"}},
		Gates:     []spec.Gate{{ID: "g1", Claim: "C1", Command: "true"}},
		Mutations: []spec.Mutation{{ID: "m1", Claim: "C1", File: "x.go", Find: "a", Replace: "b", Test: "true"}},
	}
	input := baseInput(loaded)
	input.Gates = []evidence.GateRecord{{ID: "g1", Claim: "C1", Passed: true}}
	input.Mutations = []evidence.MutationRecord{{ID: "m1", Claim: "C1", Status: mutation.Survived}}
	manifest := evidence.Build(input)
	if manifest.Verdict != evidence.VerdictFail || manifest.Claims[0].Status != evidence.ClaimFail {
		t.Fatalf("verdict = %s, claim = %s, want fail/fail", manifest.Verdict, manifest.Claims[0].Status)
	}
}

// mutationSpec is a one-claim, one-mutant specification with a policy attached.
func mutationSpec(policy *spec.MutationPolicy) *spec.Spec {
	return &spec.Spec{
		Claims: []spec.Claim{{ID: "C1", Statement: "the thing holds"}},
		Gates:  []spec.Gate{{ID: "g1", Claim: "C1", Command: "true"}},
		Mutations: []spec.Mutation{
			{ID: "m1", Claim: "C1", File: "x.go", Find: "a", Replace: "b", Test: "true"},
			{ID: "m2", Claim: "C1", File: "y.go", Find: "c", Replace: "d", Test: "true"},
		},
		MutationPolicy: policy,
	}
}

func TestBuildAcceptsRegisteredSurvivorWithinBudget(t *testing.T) {
	t.Parallel()
	loaded := mutationSpec(&spec.MutationPolicy{
		MaxEscapeRate:   0.5,
		MinValidMutants: 1,
		KnownSurvivors:  []spec.KnownSurvivor{{ID: "m1", Reason: "equivalent mutant: the branch is unreachable"}},
	})
	input := baseInput(loaded)
	input.Gates = []evidence.GateRecord{{ID: "g1", Claim: "C1", Passed: true}}
	input.Mutations = []evidence.MutationRecord{
		{ID: "m1", Claim: "C1", Status: mutation.Survived},
		{ID: "m2", Claim: "C1", Status: mutation.Killed},
	}
	manifest := evidence.Build(input)
	if manifest.Verdict != evidence.VerdictPass {
		t.Fatalf("verdict = %s, want pass (violations: %v)", manifest.Verdict, manifest.PolicyViolations)
	}
	if manifest.Summary.EscapeRate != 0.5 || manifest.Summary.MutationsValid != 2 {
		t.Fatalf("escape = %v over %d valid, want 0.5 over 2", manifest.Summary.EscapeRate, manifest.Summary.MutationsValid)
	}
	if len(manifest.Survivors) != 1 || !manifest.Survivors[0].Registered || manifest.Survivors[0].Reason == "" {
		t.Fatalf("survivors = %+v, want one registered survivor with a reason", manifest.Survivors)
	}
}

func TestBuildFailsOnEscapeOverBudgetAndUnregistered(t *testing.T) {
	t.Parallel()
	loaded := mutationSpec(&spec.MutationPolicy{MaxEscapeRate: 0.25})
	input := baseInput(loaded)
	input.Gates = []evidence.GateRecord{{ID: "g1", Claim: "C1", Passed: true}}
	input.Mutations = []evidence.MutationRecord{
		{ID: "m1", Claim: "C1", Status: mutation.Survived},
		{ID: "m2", Claim: "C1", Status: mutation.Killed},
	}
	manifest := evidence.Build(input)
	if manifest.Verdict != evidence.VerdictFail {
		t.Fatalf("verdict = %s, want fail", manifest.Verdict)
	}
	if len(manifest.PolicyViolations) != 2 {
		t.Fatalf("violations = %v, want an unregistered survivor and an over-budget rate", manifest.PolicyViolations)
	}
}

func TestBuildFailsWhenSuiteShrinksBelowFloor(t *testing.T) {
	t.Parallel()
	loaded := mutationSpec(&spec.MutationPolicy{MaxEscapeRate: 1, MinValidMutants: 2})
	input := baseInput(loaded)
	input.Gates = []evidence.GateRecord{{ID: "g1", Claim: "C1", Passed: true}}
	input.Mutations = []evidence.MutationRecord{{ID: "m1", Claim: "C1", Status: mutation.Killed}}
	manifest := evidence.Build(input)
	if manifest.Verdict != evidence.VerdictFail {
		t.Fatalf("verdict = %s, want fail", manifest.Verdict)
	}
	if len(manifest.PolicyViolations) != 1 || !strings.Contains(manifest.PolicyViolations[0], "at least 2") {
		t.Fatalf("violations = %v, want the suite floor", manifest.PolicyViolations)
	}
}

func TestRenderReportStatesTheVerdict(t *testing.T) {
	t.Parallel()
	loaded := &spec.Spec{
		Claims:      []spec.Claim{{ID: "C1", Statement: "the thing holds | with a pipe"}},
		Gates:       []spec.Gate{{ID: "g1", Claim: "C1", Command: "true"}},
		Limitations: []string{"topology partitions are not tested"},
	}
	input := baseInput(loaded)
	input.Gates = []evidence.GateRecord{{ID: "g1", Claim: "C1", Passed: true, DurationMS: 12}}
	report := evidence.RenderReport(evidence.Build(input))
	for _, want := range []string{"结论：**通过", "`C1`", "topology partitions", "trustlab verify"} {
		if !strings.Contains(report, want) {
			t.Fatalf("report missing %q:\n%s", want, report)
		}
	}
}

func TestRenderReportShowsTheEscapeRate(t *testing.T) {
	t.Parallel()
	policy := &spec.MutationPolicy{
		MaxEscapeRate:  0.5,
		KnownSurvivors: []spec.KnownSurvivor{{ID: "m1", Reason: "equivalent: unreachable branch"}},
	}
	loaded := mutationSpec(policy)
	input := baseInput(loaded)
	input.Gates = []evidence.GateRecord{{ID: "g1", Claim: "C1", Passed: true}}
	input.Mutations = []evidence.MutationRecord{
		{ID: "m1", Claim: "C1", Status: mutation.Survived},
		{ID: "m2", Claim: "C1", Status: mutation.Killed},
	}
	report := evidence.RenderReport(evidence.Build(input))
	for _, want := range []string{"变异逃逸率", "0.5000", "unreachable branch"} {
		if !strings.Contains(report, want) {
			t.Fatalf("report missing %q:\n%s", want, report)
		}
	}
}

func TestVerifyLogsDetectsTampering(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "logs", "gate-g1.log")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}
	digest, err := evidence.DigestFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	manifest := &evidence.Manifest{Gates: []evidence.GateRecord{{ID: "g1", Log: "logs/gate-g1.log", LogSHA256: digest}}}
	if problems := evidence.VerifyLogs(dir, manifest); len(problems) != 0 {
		t.Fatalf("problems before tampering: %v", problems)
	}
	if err := os.WriteFile(logPath, []byte("edited"), 0o644); err != nil {
		t.Fatal(err)
	}
	if problems := evidence.VerifyLogs(dir, manifest); len(problems) == 0 {
		t.Fatal("VerifyLogs did not detect a changed log")
	}
}

func TestTailKeepsTheEnd(t *testing.T) {
	t.Parallel()
	got := evidence.Tail("first\nsecond\nthird", 12)
	if !strings.HasSuffix(got, "third") {
		t.Fatalf("Tail = %q, want it to end with third", got)
	}
	if !strings.HasPrefix(got, "…") {
		t.Fatalf("Tail = %q, want a truncation marker", got)
	}
}
