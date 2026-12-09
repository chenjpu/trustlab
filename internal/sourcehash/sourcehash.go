// Package sourcehash builds a content anchor for the exact working tree that a
// run measured. The anchor covers the files a build can read: tracked files when
// the tree is a repository, every regular file when it is not. Dirty paths are
// recorded so an anchor over uncommitted work is never mistaken for a release.
package sourcehash

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// Snapshot describes the measured working tree.
type Snapshot struct {
	Dir          string   `json:"dir"`
	Commit       string   `json:"commit"`
	Branch       string   `json:"branch"`
	Dirty        bool     `json:"dirty"`
	DirtyPaths   []string `json:"dirty_paths,omitempty"`
	TrackedFiles int      `json:"tracked_files"`
	Bytes        int64    `json:"bytes"`
	SHA256       string   `json:"sha256"`
}

// Take computes the snapshot.
func Take(ctx context.Context, dir string) (Snapshot, error) {
	snapshot := Snapshot{Dir: dir}
	var files []string
	commit, err := gitOutput(ctx, dir, "rev-parse", "HEAD")
	if err != nil {
		// An unversioned tree cannot be reproduced from a commit, but its bytes
		// can still be anchored. Hash every regular file and mark it dirty.
		snapshot.Dirty = true
		snapshot.DirtyPaths = []string{"<not a git repository>"}
		files, err = walkFiles(dir)
		if err != nil {
			return snapshot, err
		}
	} else {
		snapshot.Commit = strings.TrimSpace(commit)
		if branch, branchErr := gitOutput(ctx, dir, "rev-parse", "--abbrev-ref", "HEAD"); branchErr == nil {
			snapshot.Branch = strings.TrimSpace(branch)
		}
		status, statusErr := gitOutput(ctx, dir, "status", "--porcelain")
		if statusErr != nil {
			return snapshot, fmt.Errorf("git status: %w", statusErr)
		}
		for _, line := range strings.Split(strings.TrimRight(status, "\n"), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			snapshot.Dirty = true
			snapshot.DirtyPaths = append(snapshot.DirtyPaths, strings.TrimSpace(line))
		}
		listed, listErr := gitOutput(ctx, dir, "ls-files", "-z")
		if listErr != nil {
			return snapshot, fmt.Errorf("git ls-files: %w", listErr)
		}
		for _, relative := range strings.Split(listed, "\x00") {
			if relative != "" {
				files = append(files, relative)
			}
		}
	}

	digest, err := hashFiles(dir, files, &snapshot)
	if err != nil {
		return snapshot, err
	}
	snapshot.SHA256 = digest
	return snapshot, nil
}

func hashFiles(dir string, files []string, snapshot *Snapshot) (string, error) {
	outer := sha256.New()
	for _, relative := range files {
		relative = strings.ReplaceAll(relative, `\`, "/")
		absolute := filepath.Join(dir, filepath.FromSlash(relative))
		fileHash := sha256.New()
		file, openErr := os.Open(absolute)
		if openErr != nil {
			// A deleted working-tree file is a legitimate dirty state. Record a
			// stable marker so the anchor still changes when the file returns.
			_, _ = fmt.Fprintf(outer, "%s\x00missing\x00", relative)
			snapshot.TrackedFiles++
			continue
		}
		size, copyErr := io.Copy(fileHash, file)
		closeErr := file.Close()
		if copyErr != nil {
			return "", fmt.Errorf("hash %s: %w", relative, copyErr)
		}
		if closeErr != nil {
			return "", fmt.Errorf("close %s: %w", relative, closeErr)
		}
		_, _ = fmt.Fprintf(outer, "%s\x00%d\x00%x\x00", relative, size, fileHash.Sum(nil))
		snapshot.TrackedFiles++
		snapshot.Bytes += size
	}
	return hex.EncodeToString(outer.Sum(nil)), nil
}

// walkFiles lists regular files relative to dir, skipping repository and editor
// state that cannot affect the build.
func walkFiles(dir string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path == dir {
				return nil
			}
			switch entry.Name() {
			case ".git", ".idea", "node_modules":
				return fs.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		relative, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(relative))
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

func gitOutput(ctx context.Context, dir string, args ...string) (string, error) {
	command := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
	output, err := command.Output()
	if err != nil {
		return "", err
	}
	return string(output), nil
}
