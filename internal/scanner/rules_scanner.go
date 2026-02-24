package scanner

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/filastudio/laravel-vigil-scanner/internal/models"
	"github.com/filastudio/laravel-vigil-scanner/internal/rules"
	"gopkg.in/yaml.v3"
)

// RulesScanner runs pattern-based security checks from YAML rule files.
type RulesScanner struct {
	rulesDir string
}

func NewRulesScanner(rulesDir string) *RulesScanner {
	return &RulesScanner{rulesDir: rulesDir}
}

func (s *RulesScanner) Name() string {
	return "rules-scanner"
}

func (s *RulesScanner) Scan(ctx *models.ProjectContext) ([]models.Finding, error) {
	ruleSet, err := s.loadRules()
	if err != nil {
		return nil, fmt.Errorf("failed to load rules: %w", err)
	}

	var findings []models.Finding
	for _, rule := range ruleSet {
		if !rule.Enabled {
			continue
		}
		ruleFindings, err := s.applyRule(rule, ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  [warn] Error applying rule %s: %v\n", rule.ID, err)
			continue
		}
		findings = append(findings, ruleFindings...)
	}

	return findings, nil
}

func (s *RulesScanner) loadRules() ([]rules.Rule, error) {
	var allRules []rules.Rule

	// Load from external rules directory if it exists
	if s.rulesDir != "" {
		if _, err := os.Stat(s.rulesDir); err == nil {
			entries, err := os.ReadDir(s.rulesDir)
			if err == nil {
				for _, entry := range entries {
					if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
						continue
					}
					filePath := filepath.Join(s.rulesDir, entry.Name())
					fileRules, err := loadRulesFromFile(filePath)
					if err != nil {
						fmt.Fprintf(os.Stderr, "  [warn] Failed to load rules from %s: %v\n", filePath, err)
						continue
					}
					allRules = append(allRules, fileRules...)
				}
			}
		}
	}

	// If no external rules, use built-in rules
	if len(allRules) == 0 {
		allRules = rules.BuiltinRules()
	}

	return allRules, nil
}

func loadRulesFromFile(path string) ([]rules.Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var ruleFile rules.RuleFile
	if err := yaml.Unmarshal(data, &ruleFile); err != nil {
		return nil, err
	}

	return ruleFile.Rules, nil
}

func (s *RulesScanner) applyRule(rule rules.Rule, ctx *models.ProjectContext) ([]models.Finding, error) {
	var findings []models.Finding

	for _, pattern := range rule.Patterns {
		files, err := getTargetFiles(pattern.Target, ctx.ProjectPath)
		if err != nil {
			continue
		}

		for _, filePath := range files {
			fileFindings, err := s.checkFile(rule, pattern, filePath, ctx.ProjectPath)
			if err != nil {
				continue
			}
			findings = append(findings, fileFindings...)
		}
	}

	return findings, nil
}

func (s *RulesScanner) checkFile(rule rules.Rule, pattern rules.Pattern, filePath, projectPath string) ([]models.Finding, error) {
	var findings []models.Finding

	if pattern.Type == "file-exists" {
		matches, _ := filepath.Glob(filepath.Join(projectPath, pattern.Pattern))
		exists := len(matches) > 0
		if (exists && !pattern.Negative) || (!exists && pattern.Negative) {
			relPath, _ := filepath.Rel(projectPath, filePath)
			findings = append(findings, createFinding(rule, relPath, 0))
		}
		return findings, nil
	}

	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	relPath, _ := filepath.Rel(projectPath, filePath)
	lineNum := 0
	found := false

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()

		var matched bool
		switch pattern.Type {
		case "regex":
			re, err := regexp.Compile(pattern.Pattern)
			if err != nil {
				return nil, fmt.Errorf("invalid regex in rule %s: %w", rule.ID, err)
			}
			matched = re.MatchString(line)
		case "contains":
			matched = strings.Contains(line, pattern.Pattern)
		}

		if matched && !pattern.Negative {
			findings = append(findings, createFinding(rule, relPath, lineNum))
			found = true
			break // One finding per file per rule
		}
	}

	// Negative pattern: fire if pattern was NOT found in the file
	if pattern.Negative && !found {
		findings = append(findings, createFinding(rule, relPath, 0))
	}

	return findings, scanner.Err()
}

func createFinding(rule rules.Rule, filePath string, line int) models.Finding {
	return models.Finding{
		ID:          rule.ID,
		Title:       rule.Title,
		Description: rule.Description,
		Severity:    models.Severity(rule.Severity),
		Category:    rule.Category,
		File:        filePath,
		Line:        line,
		Remediation: rule.Remediation,
		Scanner:     "rules-scanner",
		RuleID:      rule.ID,
	}
}

// getTargetFiles returns a list of files matching the given target pattern.
func getTargetFiles(target, projectPath string) ([]string, error) {
	var pattern string

	switch target {
	case "php-files":
		pattern = "**/*.php"
	case "blade-files":
		pattern = "resources/views/**/*.blade.php"
	case "config-files":
		pattern = "config/*.php"
	case "env-files":
		pattern = ".env"
	case "routes-files":
		pattern = "routes/*.php"
	case "migration-files":
		pattern = "database/migrations/*.php"
	case "js-files":
		pattern = "resources/js/**/*.{js,ts}"
	default:
		pattern = target
	}

	return globRecursive(projectPath, pattern)
}

// globRecursive performs a recursive glob search.
func globRecursive(root, pattern string) ([]string, error) {
	var matches []string

	// Handle simple patterns
	if !strings.Contains(pattern, "**") {
		return filepath.Glob(filepath.Join(root, pattern))
	}

	// Handle ** patterns
	parts := strings.SplitN(pattern, "**", 2)
	baseDir := filepath.Join(root, strings.TrimSuffix(parts[0], "/"))
	subPattern := strings.TrimPrefix(parts[1], "/")

	err := filepath.WalkDir(baseDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			// Skip vendor directory
			if d.Name() == "vendor" || d.Name() == "node_modules" || d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}

		if subPattern == "" {
			matches = append(matches, path)
			return nil
		}

		// Match the file against the sub-pattern
		matched, err := filepath.Match(subPattern, d.Name())
		if err != nil {
			return nil
		}
		if matched {
			matches = append(matches, path)
		}
		return nil
	})

	return matches, err
}
