package scanner

import "github.com/filastudio/laravel-vigil-scanner/internal/models"

// Scanner is the interface that all security scanners must implement.
type Scanner interface {
	Name() string
	Scan(ctx *models.ProjectContext) ([]models.Finding, error)
}
