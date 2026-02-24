package orchestrator

import (
	"fmt"
	"os"
	"time"

	"github.com/filastudio/laravel-vigil-scanner/internal/eventbus"
	"github.com/filastudio/laravel-vigil-scanner/internal/models"
	"github.com/filastudio/laravel-vigil-scanner/internal/provider"
	"github.com/filastudio/laravel-vigil-scanner/internal/resolver"
	"github.com/filastudio/laravel-vigil-scanner/internal/scanner"
)

// Options holds configuration for the orchestrator.
type Options struct {
	ProjectPath      string
	RulesDir         string
	MinSeverity      models.Severity
	DisabledScanners []string
	OutputFormats    []string
	OutputDir        string
	FailOn           models.Severity
	IsGitURL         bool
	GitBranch        string
}

// Orchestrator manages the entire scan pipeline.
type Orchestrator struct {
	opts     Options
	eventBus *eventbus.EventBus
}

// New creates a new Orchestrator.
func New(opts Options, bus *eventbus.EventBus) *Orchestrator {
	return &Orchestrator{opts: opts, eventBus: bus}
}

// Run executes the full scan pipeline and returns the scan result.
func (o *Orchestrator) Run() (*models.ScanResult, error) {
	startTime := time.Now()

	// 1. Provider: prepare the project source
	o.eventBus.Publish(eventbus.Event{
		Type:    eventbus.EventScanStart,
		Payload: eventbus.ScannerPayload{Name: "orchestrator"},
	})

	var prov interface {
		Prepare() (string, error)
		Cleanup()
	}

	if o.opts.IsGitURL {
		gitProv, err := provider.NewGitProvider(o.opts.ProjectPath, o.opts.GitBranch)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize git provider: %w", err)
		}
		prov = gitProv
		fmt.Fprintf(os.Stderr, "  [info] Cloning repository: %s\n", o.opts.ProjectPath)
	} else {
		localProv, err := provider.NewLocalProvider(o.opts.ProjectPath)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize provider: %w", err)
		}
		prov = localProv
	}
	defer prov.Cleanup()

	projectPath, err := prov.Prepare()
	if err != nil {
		return nil, fmt.Errorf("failed to prepare project: %w", err)
	}

	// Check if it looks like a Laravel project
	if !provider.IsLaravelProject(projectPath) {
		fmt.Fprintf(os.Stderr, "  [warn] This does not appear to be a Laravel project (no artisan or composer.json found)\n")
	}

	// 2. Resolvers: build project context
	fmt.Fprintf(os.Stderr, "  [info] Resolving project context...\n")
	ctx, err := resolver.Resolve(projectPath)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve project context: %w", err)
	}

	// 3. Scanners: run security checks
	scanners := o.buildScanners()
	var allFindings []models.Finding

	for _, s := range scanners {
		if o.isScannerDisabled(s.Name()) {
			fmt.Fprintf(os.Stderr, "  [info] Skipping disabled scanner: %s\n", s.Name())
			continue
		}

		o.eventBus.Publish(eventbus.Event{
			Type:    eventbus.EventScannerStart,
			Payload: eventbus.ScannerPayload{Name: s.Name()},
		})

		fmt.Fprintf(os.Stderr, "  [scan] Running %s...\n", s.Name())
		findings, err := s.Scan(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  [warn] Scanner %s failed: %v\n", s.Name(), err)
		}

		for _, f := range findings {
			o.eventBus.Publish(eventbus.Event{
				Type:    eventbus.EventFinding,
				Payload: eventbus.FindingPayload{Finding: f},
			})
		}
		allFindings = append(allFindings, findings...)

		o.eventBus.Publish(eventbus.Event{
			Type:    eventbus.EventScannerEnd,
			Payload: eventbus.ScannerPayload{Name: s.Name()},
		})
	}

	// 4. Post-process: filter by severity, deduplicate
	allFindings = o.postProcess(allFindings)

	// 5. Build result
	result := &models.ScanResult{
		ProjectPath: projectPath,
		ScannedAt:   startTime,
		Findings:    allFindings,
		Summary:     models.BuildSummary(allFindings),
	}

	o.eventBus.Publish(eventbus.Event{
		Type:    eventbus.EventScanEnd,
		Payload: nil,
	})

	return result, nil
}

func (o *Orchestrator) buildScanners() []scanner.Scanner {
	return []scanner.Scanner{
		scanner.NewEnvScanner(),
		scanner.NewConfigScanner(),
		scanner.NewDependencyScanner(),
		scanner.NewRulesScanner(o.opts.RulesDir),
	}
}

func (o *Orchestrator) isScannerDisabled(name string) bool {
	for _, disabled := range o.opts.DisabledScanners {
		if disabled == name {
			return true
		}
	}
	return false
}

func (o *Orchestrator) postProcess(findings []models.Finding) []models.Finding {
	// Deduplicate by ID + File + Line
	seen := make(map[string]bool)
	var deduped []models.Finding
	for _, f := range findings {
		key := fmt.Sprintf("%s:%s:%d", f.ID, f.File, f.Line)
		if !seen[key] {
			seen[key] = true
			deduped = append(deduped, f)
		}
	}

	// Filter by minimum severity
	if o.opts.MinSeverity == "" {
		return deduped
	}
	minOrder := models.SeverityOrder[o.opts.MinSeverity]
	var filtered []models.Finding
	for _, f := range deduped {
		if models.SeverityOrder[f.Severity] >= minOrder {
			filtered = append(filtered, f)
		}
	}

	return filtered
}
