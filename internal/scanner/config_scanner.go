package scanner

import (
	"regexp"
	"strings"

	"github.com/filastudio/laravel-vigil-scanner/internal/models"
)

// ConfigScanner checks Laravel config files for security issues.
type ConfigScanner struct{}

func NewConfigScanner() *ConfigScanner {
	return &ConfigScanner{}
}

func (s *ConfigScanner) Name() string {
	return "config-scanner"
}

func (s *ConfigScanner) Scan(ctx *models.ProjectContext) ([]models.Finding, error) {
	var findings []models.Finding

	for filename, content := range ctx.ConfigFiles {
		fileFindings := s.scanConfigFile(filename, content, ctx)
		findings = append(findings, fileFindings...)
	}

	return findings, nil
}

func (s *ConfigScanner) scanConfigFile(filename, content string, ctx *models.ProjectContext) []models.Finding {
	var findings []models.Finding
	filePath := "config/" + filename

	switch filename {
	case "app.php":
		findings = append(findings, s.checkAppConfig(filePath, content)...)
	case "session.php":
		findings = append(findings, s.checkSessionConfig(filePath, content)...)
	case "cors.php":
		findings = append(findings, s.checkCorsConfig(filePath, content)...)
	case "database.php":
		findings = append(findings, s.checkDatabaseConfig(filePath, content)...)
	case "auth.php":
		findings = append(findings, s.checkAuthConfig(filePath, content)...)
	}

	// General checks for all config files
	findings = append(findings, s.checkHardcodedSecrets(filePath, content)...)

	return findings
}

func (s *ConfigScanner) checkAppConfig(filePath, content string) []models.Finding {
	var findings []models.Finding

	// CFG-001: debug => true hardcoded
	debugTruePattern := regexp.MustCompile(`'debug'\s*=>\s*true`)
	if debugTruePattern.MatchString(content) {
		findings = append(findings, models.Finding{
			ID:          "CFG-001",
			Title:       "Hardcoded debug mode in app.php",
			Description: "The 'debug' key in config/app.php is hardcoded to true. This overrides the APP_DEBUG environment variable and will enable debug mode regardless of environment.",
			Severity:    models.SeverityHigh,
			Category:    "Configuration",
			File:        filePath,
			Remediation: "Change to: 'debug' => env('APP_DEBUG', false)",
			Scanner:     "config-scanner",
			RuleID:      "CFG-001",
		})
	}

	return findings
}

func (s *ConfigScanner) checkSessionConfig(filePath, content string) []models.Finding {
	var findings []models.Finding

	// CFG-002: secure => false for session cookies
	securePattern := regexp.MustCompile(`'secure'\s*=>\s*false`)
	if securePattern.MatchString(content) {
		findings = append(findings, models.Finding{
			ID:          "CFG-002",
			Title:       "Session cookies not marked as Secure",
			Description: "Session cookies are not marked with the Secure flag. This allows them to be transmitted over unencrypted HTTP connections, making them vulnerable to interception.",
			Severity:    models.SeverityMedium,
			Category:    "Session Management",
			File:        filePath,
			Remediation: "Set 'secure' => env('SESSION_SECURE_COOKIE', true) in config/session.php",
			Scanner:     "config-scanner",
			RuleID:      "CFG-002",
		})
	}

	// CFG-003: http_only => false
	httpOnlyPattern := regexp.MustCompile(`'http_only'\s*=>\s*false`)
	if httpOnlyPattern.MatchString(content) {
		findings = append(findings, models.Finding{
			ID:          "CFG-003",
			Title:       "Session cookies not marked as HttpOnly",
			Description: "Session cookies are not marked with the HttpOnly flag. This makes them accessible to JavaScript, increasing the risk of cookie theft via XSS attacks.",
			Severity:    models.SeverityMedium,
			Category:    "Session Management",
			File:        filePath,
			Remediation: "Set 'http_only' => true in config/session.php",
			Scanner:     "config-scanner",
			RuleID:      "CFG-003",
		})
	}

	// CFG-004: same_site => null
	sameSitePattern := regexp.MustCompile(`'same_site'\s*=>\s*null`)
	if sameSitePattern.MatchString(content) {
		findings = append(findings, models.Finding{
			ID:          "CFG-004",
			Title:       "Session cookie SameSite attribute not set",
			Description: "The SameSite attribute for session cookies is not set. This may expose the application to Cross-Site Request Forgery (CSRF) attacks in some scenarios.",
			Severity:    models.SeverityLow,
			Category:    "Session Management",
			File:        filePath,
			Remediation: "Set 'same_site' => 'lax' or 'strict' in config/session.php",
			Scanner:     "config-scanner",
			RuleID:      "CFG-004",
		})
	}

	return findings
}

func (s *ConfigScanner) checkCorsConfig(filePath, content string) []models.Finding {
	var findings []models.Finding

	// CFG-005: CORS wildcard allowed_origins
	wildcardPattern := regexp.MustCompile(`'allowed_origins'\s*=>\s*\[.*'\*'.*\]`)
	if wildcardPattern.MatchString(content) {
		findings = append(findings, models.Finding{
			ID:          "CFG-005",
			Title:       "CORS wildcard origin allowed",
			Description: "CORS configuration allows requests from any origin ('*'). This can expose your API to cross-origin attacks from malicious websites.",
			Severity:    models.SeverityMedium,
			Category:    "CORS",
			File:        filePath,
			Remediation: "Restrict 'allowed_origins' to specific trusted domains in config/cors.php",
			Scanner:     "config-scanner",
			RuleID:      "CFG-005",
		})
	}

	return findings
}

func (s *ConfigScanner) checkDatabaseConfig(filePath, content string) []models.Finding {
	var findings []models.Finding

	// CFG-006: Hardcoded database password
	hardcodedPassPattern := regexp.MustCompile(`'password'\s*=>\s*'[^']{3,}'`)
	if hardcodedPassPattern.MatchString(content) {
		// Make sure it's not using env()
		if !strings.Contains(content, "env('DB_PASSWORD'") && !strings.Contains(content, `env("DB_PASSWORD"`) {
			findings = append(findings, models.Finding{
				ID:          "CFG-006",
				Title:       "Hardcoded database password in config",
				Description: "A database password appears to be hardcoded in config/database.php. Hardcoded credentials are a security risk and should never be committed to version control.",
				Severity:    models.SeverityHigh,
				Category:    "Secrets",
				File:        filePath,
				Remediation: "Use environment variables: 'password' => env('DB_PASSWORD', '')",
				Scanner:     "config-scanner",
				RuleID:      "CFG-006",
			})
		}
	}

	return findings
}

func (s *ConfigScanner) checkAuthConfig(filePath, content string) []models.Finding {
	var findings []models.Finding

	// CFG-007: Using md5 or sha1 for password hashing
	weakHashPattern := regexp.MustCompile(`'driver'\s*=>\s*'(md5|sha1)'`)
	if weakHashPattern.MatchString(content) {
		findings = append(findings, models.Finding{
			ID:          "CFG-007",
			Title:       "Weak password hashing algorithm",
			Description: "A weak hashing algorithm (MD5 or SHA1) is configured for password hashing. These algorithms are cryptographically broken and should not be used for passwords.",
			Severity:    models.SeverityCritical,
			Category:    "Cryptography",
			File:        filePath,
			Remediation: "Use Laravel's default bcrypt or argon2 hashing drivers.",
			Scanner:     "config-scanner",
			RuleID:      "CFG-007",
		})
	}

	return findings
}

func (s *ConfigScanner) checkHardcodedSecrets(filePath, content string) []models.Finding {
	var findings []models.Finding

	// CFG-008: Hardcoded API keys or secrets
	patterns := []struct {
		pattern     *regexp.Regexp
		description string
	}{
		{regexp.MustCompile(`(?i)'(secret|api_key|api_secret|token|password)'\s*=>\s*'[A-Za-z0-9+/=]{16,}'`), "hardcoded secret"},
		{regexp.MustCompile(`(?i)AKIA[0-9A-Z]{16}`), "AWS Access Key ID"},
	}

	for _, p := range patterns {
		if p.pattern.MatchString(content) {
			// Ensure it's not using env()
			if !strings.Contains(content, "env(") {
				findings = append(findings, models.Finding{
					ID:          "CFG-008",
					Title:       "Potential hardcoded secret in config file",
					Description: "A potential hardcoded " + p.description + " was found in " + filePath + ". Hardcoded secrets should never be stored in configuration files that may be committed to version control.",
					Severity:    models.SeverityHigh,
					Category:    "Secrets",
					File:        filePath,
					Remediation: "Move secrets to environment variables and use env() to retrieve them.",
					Scanner:     "config-scanner",
					RuleID:      "CFG-008",
				})
				break
			}
		}
	}

	return findings
}
