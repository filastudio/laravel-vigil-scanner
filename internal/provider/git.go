package provider

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// GitProvider clones a remote repository and provides a local path.
type GitProvider struct {
	repoURL string
	branch  string
	tempDir string
}

// NewGitProvider creates a provider that clones a remote git repository.
// repoURL can be any valid git URL: https://github.com/user/repo or git@github.com:user/repo.git
func NewGitProvider(repoURL, branch string) (*GitProvider, error) {
	if repoURL == "" {
		return nil, fmt.Errorf("repository URL cannot be empty")
	}
	return &GitProvider{
		repoURL: repoURL,
		branch:  branch,
	}, nil
}

// Prepare clones the repository into a temporary directory and returns the path.
func (g *GitProvider) Prepare() (string, error) {
	tmpDir, err := os.MkdirTemp("", "vigil-git-*")
	if err != nil {
		return "", fmt.Errorf("creating temp dir: %w", err)
	}
	g.tempDir = tmpDir

	args := []string{"clone", "--depth=1", "--single-branch"}
	if g.branch != "" {
		args = append(args, "--branch", g.branch)
	}
	args = append(args, g.repoURL, tmpDir)

	cmd := exec.Command("git", args...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git clone failed: %w", err)
	}

	return tmpDir, nil
}

// Cleanup removes the temporary directory.
func (g *GitProvider) Cleanup() {
	if g.tempDir != "" {
		os.RemoveAll(g.tempDir)
	}
}

// IsGitURL returns true if the string looks like a git repository URL.
func IsGitURL(s string) bool {
	return strings.HasPrefix(s, "https://") ||
		strings.HasPrefix(s, "http://") ||
		strings.HasPrefix(s, "git@") ||
		strings.HasPrefix(s, "ssh://")
}
