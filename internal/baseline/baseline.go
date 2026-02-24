// Package baseline provides functionality to suppress known/accepted findings.
// A baseline file (.vigil-baseline.json) stores a list of acknowledged findings
// so they are not reported again in subsequent scans.
package baseline

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/filastudio/laravel-vigil-scanner/internal/models"
)

const DefaultBaselineFile = ".vigil-baseline.json"

// Entry represents a single suppressed finding.
type Entry struct {
	Fingerprint string `json:"fingerprint"`
	ID          string `json:"id"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	AddedAt     string `json:"added_at"`
	Comment     string `json:"comment,omitempty"`
}

// Baseline is the on-disk format for suppressed findings.
type Baseline struct {
	Version     string  `json:"version"`
	CreatedAt   string  `json:"created_at"`
	UpdatedAt   string  `json:"updated_at"`
	Entries     []Entry `json:"entries"`
	fingerprints map[string]bool
}

// Load reads a baseline file from disk.
func Load(path string) (*Baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading baseline %s: %w", path, err)
	}

	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("parsing baseline %s: %w", path, err)
	}

	b.fingerprints = make(map[string]bool)
	for _, e := range b.Entries {
		b.fingerprints[e.Fingerprint] = true
	}

	return &b, nil
}

// New creates an empty baseline.
func New() *Baseline {
	return &Baseline{
		Version:      "1",
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
		UpdatedAt:    time.Now().UTC().Format(time.RFC3339),
		Entries:      []Entry{},
		fingerprints: make(map[string]bool),
	}
}

// IsSuppressed returns true if the finding is in the baseline.
func (b *Baseline) IsSuppressed(f models.Finding) bool {
	if b == nil {
		return false
	}
	fp := Fingerprint(f)
	return b.fingerprints[fp]
}

// Add adds a finding to the baseline.
func (b *Baseline) Add(f models.Finding, comment string) {
	fp := Fingerprint(f)
	if b.fingerprints[fp] {
		return // already present
	}
	b.fingerprints[fp] = true
	b.Entries = append(b.Entries, Entry{
		Fingerprint: fp,
		ID:          f.RuleID,
		File:        f.File,
		Line:        f.Line,
		Title:       f.Title,
		Severity:    string(f.Severity),
		AddedAt:     time.Now().UTC().Format(time.RFC3339),
		Comment:     comment,
	})
	b.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
}

// Save writes the baseline to disk.
func (b *Baseline) Save(path string) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

// Fingerprint generates a stable hash for a finding.
func Fingerprint(f models.Finding) string {
	raw := fmt.Sprintf("%s|%s|%d|%s", f.RuleID, f.File, f.Line, f.Title)
	h := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("%x", h[:8])
}

// Filter removes suppressed findings from the list and returns
// (active findings, suppressed count).
func Filter(findings []models.Finding, b *Baseline) ([]models.Finding, int) {
	if b == nil {
		return findings, 0
	}
	var active []models.Finding
	suppressed := 0
	for _, f := range findings {
		if b.IsSuppressed(f) {
			suppressed++
		} else {
			active = append(active, f)
		}
	}
	return active, suppressed
}
