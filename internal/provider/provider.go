package provider

import (
	"fmt"
	"os"
	"path/filepath"
)

// Provider is responsible for locating and preparing the project source.
type Provider interface {
	Prepare() (string, error)
	Cleanup()
}

// LocalProvider provides access to a local directory.
type LocalProvider struct {
	path string
}

// NewLocalProvider creates a new LocalProvider for the given path.
func NewLocalProvider(path string) (*LocalProvider, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve path: %w", err)
	}

	info, err := os.Stat(absPath)
	if err != nil {
		return nil, fmt.Errorf("path does not exist: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("path is not a directory: %s", absPath)
	}

	return &LocalProvider{path: absPath}, nil
}

// Prepare returns the absolute path to the project.
func (p *LocalProvider) Prepare() (string, error) {
	return p.path, nil
}

// Cleanup does nothing for local providers.
func (p *LocalProvider) Cleanup() {}

// IsLaravelProject checks if the given path looks like a Laravel project.
func IsLaravelProject(path string) bool {
	// Check for artisan file — the primary indicator of a Laravel project
	artisanPath := filepath.Join(path, "artisan")
	if _, err := os.Stat(artisanPath); err == nil {
		return true
	}

	// Check for composer.json with laravel/framework dependency
	composerPath := filepath.Join(path, "composer.json")
	if _, err := os.Stat(composerPath); err == nil {
		return true
	}

	return false
}
