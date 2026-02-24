package scanner

import (
	"path/filepath"
	"strings"

	"github.com/filastudio/laravel-vigil-scanner/internal/models"
)

// EnvScanner checks the .env file for security misconfigurations.
type EnvScanner struct{}

func NewEnvScanner() *EnvScanner {
	return &EnvScanner{}
}

func (s *EnvScanner) Name() string {
	return "env-scanner"
}

func (s *EnvScanner) Scan(ctx *models.ProjectContext) ([]models.Finding, error) {
	var findings []models.Finding
	envFile := filepath.Join(ctx.ProjectPath, ".env")

	// ENV-001: Missing .env file
	if !ctx.HasEnvFile {
		findings = append(findings, models.Finding{
			ID:          "ENV-001",
			Title:       "Missing .env file",
			Description: "The .env file is missing. Laravel requires this file for environment-specific configuration.",
			Severity:    models.SeverityInfo,
			Category:    "Configuration",
			File:        ".env",
			Remediation: "Create a .env file by copying .env.example: `cp .env.example .env && php artisan key:generate`",
			Scanner:     s.Name(),
			RuleID:      "ENV-001",
		})
		return findings, nil
	}

	// ENV-002: APP_DEBUG=true in production
	if debug, ok := ctx.EnvVars["APP_DEBUG"]; ok {
		if strings.ToLower(debug) == "true" {
			appEnv := ctx.EnvVars["APP_ENV"]
			severity := models.SeverityMedium
			if appEnv == "production" {
				severity = models.SeverityHigh
			}
			findings = append(findings, models.Finding{
				ID:          "ENV-002",
				Title:       "APP_DEBUG is enabled",
				Description: "APP_DEBUG=true exposes detailed error messages, stack traces, and environment variables to end users. This is a significant security risk in production environments.",
				Severity:    severity,
				Category:    "Configuration",
				File:        envFile,
				Remediation: "Set APP_DEBUG=false in your production .env file.",
				Scanner:     s.Name(),
				RuleID:      "ENV-002",
			})
		}
	}

	// ENV-003: Empty or missing APP_KEY
	appKey, hasKey := ctx.EnvVars["APP_KEY"]
	if !hasKey || appKey == "" {
		findings = append(findings, models.Finding{
			ID:          "ENV-003",
			Title:       "Empty or missing APP_KEY",
			Description: "APP_KEY is empty or not set. Laravel uses this key for all encrypted values, including session cookies. Without it, your application is insecure.",
			Severity:    models.SeverityCritical,
			Category:    "Cryptography",
			File:        envFile,
			Remediation: "Generate a new application key: `php artisan key:generate`",
			Scanner:     s.Name(),
			RuleID:      "ENV-003",
		})
	}

	// ENV-004: Weak or default APP_KEY
	if hasKey && appKey != "" {
		if appKey == "SomeRandomString" || appKey == "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" {
			findings = append(findings, models.Finding{
				ID:          "ENV-004",
				Title:       "Weak or default APP_KEY detected",
				Description: "The APP_KEY appears to be a default or placeholder value. This means your application's encryption is predictable and can be compromised.",
				Severity:    models.SeverityCritical,
				Category:    "Cryptography",
				File:        envFile,
				Remediation: "Generate a new, secure application key: `php artisan key:generate`",
				Scanner:     s.Name(),
				RuleID:      "ENV-004",
			})
		}
	}

	// ENV-005: Non-production APP_ENV
	if appEnv, ok := ctx.EnvVars["APP_ENV"]; ok {
		if appEnv != "production" && appEnv != "prod" {
			findings = append(findings, models.Finding{
				ID:          "ENV-005",
				Title:       "Non-production APP_ENV detected",
				Description: "APP_ENV is set to '" + appEnv + "'. If this is a production server, this setting may enable features that are not suitable for production use.",
				Severity:    models.SeverityMedium,
				Category:    "Configuration",
				File:        envFile,
				Remediation: "Set APP_ENV=production in your production .env file.",
				Scanner:     s.Name(),
				RuleID:      "ENV-005",
			})
		}
	}

	// ENV-006: Empty DB_PASSWORD
	if dbPass, ok := ctx.EnvVars["DB_PASSWORD"]; ok {
		if dbPass == "" {
			findings = append(findings, models.Finding{
				ID:          "ENV-006",
				Title:       "Empty database password",
				Description: "DB_PASSWORD is empty. Running a database without a password is a significant security risk.",
				Severity:    models.SeverityLow,
				Category:    "Authentication",
				File:        envFile,
				Remediation: "Set a strong password for your database user.",
				Scanner:     s.Name(),
				RuleID:      "ENV-006",
			})
		}
	}

	// ENV-007: File-based sessions in production
	if sessionDriver, ok := ctx.EnvVars["SESSION_DRIVER"]; ok {
		if sessionDriver == "file" {
			appEnv := ctx.EnvVars["APP_ENV"]
			if appEnv == "production" {
				findings = append(findings, models.Finding{
					ID:          "ENV-007",
					Title:       "File-based sessions in production",
					Description: "SESSION_DRIVER=file is not recommended for production. File sessions can be read by other processes on the server and do not scale across multiple servers.",
					Severity:    models.SeverityLow,
					Category:    "Configuration",
					File:        envFile,
					Remediation: "Use a more secure session driver such as 'redis' or 'database' in production.",
					Scanner:     s.Name(),
					RuleID:      "ENV-007",
				})
			}
		}
	}

	// ENV-008: Insecure MAIL_MAILER
	if mailer, ok := ctx.EnvVars["MAIL_MAILER"]; ok {
		if mailer == "log" || mailer == "array" {
			appEnv := ctx.EnvVars["APP_ENV"]
			if appEnv == "production" {
				findings = append(findings, models.Finding{
					ID:          "ENV-008",
					Title:       "Development mail driver in production",
					Description: "MAIL_MAILER is set to '" + mailer + "' which is a development-only driver. Emails will not be sent to real recipients.",
					Severity:    models.SeverityMedium,
					Category:    "Configuration",
					File:        envFile,
					Remediation: "Configure a proper mail driver (smtp, mailgun, ses, etc.) for production.",
					Scanner:     s.Name(),
					RuleID:      "ENV-008",
				})
			}
		}
	}

	return findings, nil
}
