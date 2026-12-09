package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/chenjpu/trustlab/internal/evidence"
	"github.com/chenjpu/trustlab/internal/mutation"
	"github.com/chenjpu/trustlab/internal/spec"
)

// escapeManifest returns a manifest whose summary matches three records: two
// killed and one survivor, rate 1/3.
func escapeManifest(policy *spec.MutationPolicy) *evidence.Manifest {
	budget := 0.0
	if policy != nil {
		budget = policy.MaxEscapeRate
	}
	return &evidence.Manifest{
		GeneratedAt:    time.Unix(1700000000, 0).UTC(),
		Subject:        evidence.Subject{Commit: "0123456789abcdef"},
		MutationPolicy: policy,
		Mutations: []evidence.MutationRecord{
			{ID: "m1", Claim: "C1", Status: mutation.Killed},
			{ID: "m2", Claim: "C1", Status: mutation.Killed},
			{ID: "m3", Claim: "C1", Status: mutation.Survived},
		},
		Survivors: []evidence.SurvivorRecord{{ID: "m3", Claim: "C1"}},
		Summary: evidence.Summary{
			Mutations:        3,
			MutationsKilled:  2,
			MutationsSurvive: 1,
			MutationsValid:   3,
			EscapeRate:       1.0 / 3.0,
			EscapeBudget:     budget,
		},
	}
}

func TestVerifyEscapeAcceptsConsistentSummary(t *testing.T) {
	t.Parallel()
	policy := &spec.MutationPolicy{MaxEscapeRate: 1}
	manifest := escapeManifest(policy)
	if problems := verifyEscape(manifest, &spec.Spec{MutationPolicy: policy}); len(problems) != 0 {
		t.Fatalf("problems = %v, want none", problems)
	}
}

func TestVerifyEscapeDetectsDoctoredSummary(t *testing.T) {
	t.Parallel()
	manifest := escapeManifest(nil)
	manifest.Summary.MutationsSurvive = 0
	manifest.Summary.EscapeRate = 0
	problems := verifyEscape(manifest, &spec.Spec{})
	if len(problems) == 0 {
		t.Fatal("verifyEscape accepted a summary that hides the survivor")
	}
}

func TestVerifyEscapeEnforcesBudgetAndFloor(t *testing.T) {
	t.Parallel()
	policy := &spec.MutationPolicy{MaxEscapeRate: 0.1, MinValidMutants: 5}
	manifest := escapeManifest(policy)
	problems := verifyEscape(manifest, &spec.Spec{MutationPolicy: policy})
	if len(problems) != 2 {
		t.Fatalf("problems = %v, want a budget violation and a floor violation", problems)
	}
}

func TestVerifyEscapeChecksTheSurvivorTable(t *testing.T) {
	t.Parallel()

	registered := &spec.MutationPolicy{
		MaxEscapeRate:  1,
		KnownSurvivors: []spec.KnownSurvivor{{ID: "m3", Reason: "equivalent: the branch is unreachable"}},
	}
	good := escapeManifest(registered)
	good.Survivors[0].Registered = true
	good.Survivors[0].Reason = "equivalent: the branch is unreachable"
	good.Summary.KnownSurvivors = 1
	if problems := verifyEscape(good, &spec.Spec{MutationPolicy: registered}); len(problems) != 0 {
		t.Fatalf("problems = %v, want none for a registered survivor", problems)
	}

	// The same records, but the spec does not register m3: the table claims a
	// registration the policy does not grant.
	doctored := escapeManifest(&spec.MutationPolicy{MaxEscapeRate: 1})
	doctored.Survivors[0].Registered = true
	doctored.Summary.KnownSurvivors = 1
	if problems := verifyEscape(doctored, &spec.Spec{MutationPolicy: &spec.MutationPolicy{MaxEscapeRate: 1}}); len(problems) == 0 {
		t.Fatal("verifyEscape accepted a survivor marked registered without a policy entry")
	}

	// A survivor row naming a mutant that did not survive.
	relaxed := &spec.MutationPolicy{MaxEscapeRate: 1}
	extra := escapeManifest(relaxed)
	extra.Survivors = append(extra.Survivors, evidence.SurvivorRecord{ID: "m9", Claim: "C1"})
	if problems := verifyEscape(extra, &spec.Spec{MutationPolicy: relaxed}); len(problems) == 0 {
		t.Fatal("verifyEscape accepted a survivor row for a mutant that did not survive")
	}
}

func writeManifest(t *testing.T, root, name string, manifest *evidence.Manifest) {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestScoreEvidenceFailsTheLatestRunOverCeiling(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	old := escapeManifest(nil)
	old.GeneratedAt = time.Unix(1700000000, 0).UTC()
	old.Summary.EscapeRate = 0
	old.Summary.MutationsSurvive = 0
	old.Summary.MutationsKilled = 3
	writeManifest(t, root, "old", old)

	latest := escapeManifest(nil)
	latest.GeneratedAt = time.Unix(1700001000, 0).UTC()
	writeManifest(t, root, "latest", latest)

	if err := scoreEvidence([]string{"-dir", root, "-max-rate", "0.5"}); err != nil {
		t.Fatalf("scoreEvidence within the ceiling: %v", err)
	}
	if err := scoreEvidence([]string{"-dir", root, "-max-rate", "0.1"}); err == nil {
		t.Fatal("scoreEvidence accepted a latest run over the ceiling")
	}
}

// TestPortablePathKeepsEvidenceFreeOfTheMachineLayout pins the manifest field
// rule: a path under the working directory is recorded relative to it, and a
// path outside it keeps a relative form instead of an absolute one.
func TestPortablePathKeepsEvidenceFreeOfTheMachineLayout(t *testing.T) {
	workdir := t.TempDir()
	t.Chdir(workdir)
	if got := portablePath(filepath.Join(workdir, "specs", "trustlab.json")); got != "specs/trustlab.json" {
		t.Fatalf("portablePath = %q, want the path relative to the working directory", got)
	}
	if got := portablePath(filepath.Join(filepath.Dir(workdir), "sibling", "spec.json")); got != "../sibling/spec.json" {
		t.Fatalf("portablePath outside the tree = %q, want a relative form", got)
	}
}
