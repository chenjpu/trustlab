package sourcehash_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/chenjpu/trustlab/internal/sourcehash"
)

// git runs a throwaway repository command. Signing is disabled explicitly: a
// global commit.gpgsign would make the test depend on the operator's GPG agent
// and hang whenever the key needs a passphrase in a non-interactive run.
func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	flags := append([]string{
		"-c", "commit.gpgsign=false",
		"-c", "tag.gpgsign=false",
		"-C", dir,
	}, args...)
	command := exec.Command("git", flags...)
	command.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=trustlab",
		"GIT_AUTHOR_EMAIL=trustlab@example.invalid",
		"GIT_COMMITTER_NAME=trustlab",
		"GIT_COMMITTER_EMAIL=trustlab@example.invalid",
	)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, output)
	}
}

func TestSnapshotChangesWithContent(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not available")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.txt"), []byte("two\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "init")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-m", "initial")

	first, err := sourcehash.Take(context.Background(), dir)
	if err != nil {
		t.Fatalf("Take: %v", err)
	}
	if first.Dirty {
		t.Fatalf("dirty = true, want a clean tree: %v", first.DirtyPaths)
	}
	if first.TrackedFiles != 2 {
		t.Fatalf("tracked files = %d, want 2", first.TrackedFiles)
	}
	if first.SHA256 == "" || first.Commit == "" {
		t.Fatalf("snapshot missing anchors: %+v", first)
	}

	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dirty, err := sourcehash.Take(context.Background(), dir)
	if err != nil {
		t.Fatalf("Take: %v", err)
	}
	if !dirty.Dirty {
		t.Fatal("dirty = false after modifying a tracked file")
	}
	if dirty.SHA256 == first.SHA256 {
		t.Fatal("source anchor did not change after modifying a tracked file")
	}
	if dirty.Commit != first.Commit {
		t.Fatalf("commit changed from %s to %s without a commit", first.Commit, dirty.Commit)
	}

	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	restored, err := sourcehash.Take(context.Background(), dir)
	if err != nil {
		t.Fatalf("Take: %v", err)
	}
	if restored.SHA256 != first.SHA256 {
		t.Fatal("restoring the content did not restore the source anchor")
	}
}

func TestSnapshotWithoutGit(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "file.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	snapshot, err := sourcehash.Take(context.Background(), dir)
	if err != nil {
		t.Fatalf("Take: %v", err)
	}
	if !snapshot.Dirty {
		t.Fatal("a tree without a repository must be marked dirty")
	}
	if snapshot.TrackedFiles != 1 {
		t.Fatalf("hashed files = %d, want 1", snapshot.TrackedFiles)
	}
	if snapshot.SHA256 == "" {
		t.Fatal("an unversioned tree still needs a content anchor")
	}
}
