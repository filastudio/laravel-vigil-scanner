package resolver

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/filastudio/laravel-vigil-scanner/internal/models"
)

// Resolve builds a ProjectContext from the given project path.
func Resolve(projectPath string) (*models.ProjectContext, error) {
	ctx := &models.ProjectContext{
		ProjectPath: projectPath,
		EnvVars:     make(map[string]string),
		ConfigFiles: make(map[string]string),
		ScannedAt:   time.Now(),
	}

	// Resolve composer.json
	if err := resolveComposerJSON(ctx); err != nil {
		// Non-fatal: project might not have composer.json
		fmt.Fprintf(os.Stderr, "  [warn] Could not parse composer.json: %v\n", err)
	}

	// Resolve composer.lock
	if err := resolveComposerLock(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "  [warn] Could not parse composer.lock: %v\n", err)
	}

	// Resolve .env file
	if err := resolveEnvFile(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "  [warn] Could not parse .env: %v\n", err)
	}

	// Resolve config files
	if err := resolveConfigFiles(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "  [warn] Could not read config files: %v\n", err)
	}

	return ctx, nil
}

func resolveComposerJSON(ctx *models.ProjectContext) error {
	composerPath := filepath.Join(ctx.ProjectPath, "composer.json")
	data, err := os.ReadFile(composerPath)
	if err != nil {
		return err
	}

	var composerJSON models.ComposerJSON
	if err := json.Unmarshal(data, &composerJSON); err != nil {
		return fmt.Errorf("failed to parse composer.json: %w", err)
	}

	// Extract Laravel version from require
	if version, ok := composerJSON.Require["laravel/framework"]; ok {
		ctx.LaravelVersion = version
	}

	// Extract PHP version
	if version, ok := composerJSON.Require["php"]; ok {
		ctx.PHPVersion = version
	}

	return nil
}

func resolveComposerLock(ctx *models.ProjectContext) error {
	lockPath := filepath.Join(ctx.ProjectPath, "composer.lock")
	data, err := os.ReadFile(lockPath)
	if err != nil {
		return err
	}

	ctx.HasComposerLock = true

	var lock models.ComposerLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return fmt.Errorf("failed to parse composer.lock: %w", err)
	}

	ctx.Packages = lock.Packages
	ctx.DevPackages = lock.PackagesDev

	return nil
}

func resolveEnvFile(ctx *models.ProjectContext) error {
	envPath := filepath.Join(ctx.ProjectPath, ".env")
	f, err := os.Open(envPath)
	if err != nil {
		return err
	}
	defer f.Close()

	ctx.HasEnvFile = true

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			key := strings.TrimSpace(parts[0])
			value := strings.TrimSpace(parts[1])
			// Remove surrounding quotes
			value = strings.Trim(value, `"'`)
			ctx.EnvVars[key] = value
		}
	}

	return scanner.Err()
}

func resolveConfigFiles(ctx *models.ProjectContext) error {
	configDir := filepath.Join(ctx.ProjectPath, "config")
	entries, err := os.ReadDir(configDir)
	if err != nil {
		return err
	}

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".php") {
			continue
		}
		filePath := filepath.Join(configDir, entry.Name())
		content, err := os.ReadFile(filePath)
		if err != nil {
			continue
		}
		ctx.ConfigFiles[entry.Name()] = string(content)
	}

	return nil
}
