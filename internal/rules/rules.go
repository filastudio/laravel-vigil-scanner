package rules

// Rule represents a single security rule.
type Rule struct {
	ID          string    `yaml:"id"`
	Title       string    `yaml:"title"`
	Description string    `yaml:"description"`
	Severity    string    `yaml:"severity"`
	Category    string    `yaml:"category"`
	Enabled     bool      `yaml:"enabled"`
	Patterns    []Pattern `yaml:"patterns"`
	Remediation string    `yaml:"remediation"`
}

// Pattern defines how to match a rule.
type Pattern struct {
	Type     string `yaml:"type"`    // regex, contains, file-exists
	Target   string `yaml:"target"`  // php-files, blade-files, etc.
	Pattern  string `yaml:"pattern"`
	Negative bool   `yaml:"negative"`
}

// RuleFile is the top-level structure of a YAML rule file.
type RuleFile struct {
	Rules []Rule `yaml:"rules"`
}

// BuiltinRules returns the default set of security rules.
func BuiltinRules() []Rule {
	return []Rule{
		// =====================
		// SECRETS
		// =====================
		{
			ID:          "SEC-001",
			Title:       "Hardcoded password in PHP file",
			Description: "A hardcoded password was found in a PHP file. Hardcoded credentials are a critical security risk.",
			Severity:    "high",
			Category:    "Secrets",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "php-files", Pattern: `(?i)\$password\s*=\s*['"][^'"]{4,}['"]`},
			},
			Remediation: "Move passwords to environment variables and use env() or config() to retrieve them.",
		},
		{
			ID:          "SEC-002",
			Title:       "Hardcoded API key or token",
			Description: "A hardcoded API key, token, or secret was found in a PHP file.",
			Severity:    "high",
			Category:    "Secrets",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "php-files", Pattern: `(?i)(api_key|api_secret|secret_key|access_token|auth_token)\s*=\s*['"][A-Za-z0-9+/=_\-]{16,}['"]`},
			},
			Remediation: "Move API keys and tokens to environment variables.",
		},
		{
			ID:          "SEC-003",
			Title:       "AWS credentials in code",
			Description: "An AWS Access Key ID pattern was found in a PHP file. This could expose your AWS account.",
			Severity:    "critical",
			Category:    "Secrets",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "php-files", Pattern: `AKIA[0-9A-Z]{16}`},
			},
			Remediation: "Remove AWS credentials from code immediately. Use IAM roles or environment variables.",
		},

		// =====================
		// SQL INJECTION
		// =====================
		{
			ID:          "INJ-001",
			Title:       "Potential SQL injection via DB::raw()",
			Description: "DB::raw() is used with what appears to be a variable or user input. This can lead to SQL injection vulnerabilities.",
			Severity:    "high",
			Category:    "Injection",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "php-files", Pattern: `DB::raw\s*\(\s*['"].*\$`},
			},
			Remediation: "Use parameter binding instead: DB::select('SELECT * FROM users WHERE id = ?', [$id])",
		},
		{
			ID:          "INJ-002",
			Title:       "Potential SQL injection via whereRaw()",
			Description: "whereRaw() is used with what appears to be a variable. This can lead to SQL injection.",
			Severity:    "high",
			Category:    "Injection",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "php-files", Pattern: `->whereRaw\s*\(\s*['"].*\$`},
			},
			Remediation: "Use parameter binding: ->whereRaw('age > ?', [$age])",
		},
		{
			ID:          "INJ-003",
			Title:       "Use of eval() function",
			Description: "The eval() function executes arbitrary PHP code. Using it with user input can lead to Remote Code Execution (RCE).",
			Severity:    "critical",
			Category:    "Injection",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "php-files", Pattern: `\beval\s*\(`},
			},
			Remediation: "Avoid using eval(). If dynamic code execution is needed, use safer alternatives.",
		},
		{
			ID:          "INJ-004",
			Title:       "Use of unserialize() with user input",
			Description: "unserialize() with untrusted data can lead to PHP Object Injection vulnerabilities.",
			Severity:    "high",
			Category:    "Injection",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "php-files", Pattern: `\bunserialize\s*\(\s*\$`},
			},
			Remediation: "Use JSON instead of PHP serialization for user-controlled data.",
		},
		{
			ID:          "INJ-005",
			Title:       "Command injection via shell_exec/exec/system",
			Description: "Shell execution functions are used with what appears to be user input, potentially allowing command injection.",
			Severity:    "critical",
			Category:    "Injection",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "php-files", Pattern: `\b(shell_exec|exec|system|passthru|popen)\s*\(\s*\$`},
			},
			Remediation: "Avoid passing user input to shell functions. If necessary, use escapeshellarg() to sanitize input.",
		},

		// =====================
		// XSS
		// =====================
		{
			ID:          "XSS-001",
			Title:       "Unescaped output in Blade template",
			Description: "Blade's {!! !!} syntax outputs raw, unescaped HTML. Using it with user-controlled data can lead to Cross-Site Scripting (XSS).",
			Severity:    "high",
			Category:    "XSS",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "blade-files", Pattern: `\{!!\s*\$`},
			},
			Remediation: "Use {{ $variable }} instead of {!! $variable !!} to automatically escape output. Only use {!! !!} for trusted HTML content.",
		},
		{
			ID:          "XSS-002",
			Title:       "Potential XSS via echo with user input",
			Description: "Direct echo of user input without escaping can lead to XSS vulnerabilities.",
			Severity:    "medium",
			Category:    "XSS",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "php-files", Pattern: `echo\s+\$_(GET|POST|REQUEST|COOKIE)\[`},
			},
			Remediation: "Use htmlspecialchars() or Laravel's e() helper to escape output.",
		},

		// =====================
		// DEBUG ARTIFACTS
		// =====================
		{
			ID:          "DBG-001",
			Title:       "Debug function dd() found in code",
			Description: "Laravel's dd() (dump and die) function was found. This should not be present in production code as it exposes internal application data.",
			Severity:    "medium",
			Category:    "Debug",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "php-files", Pattern: `\bdd\s*\(`},
			},
			Remediation: "Remove all dd() calls before deploying to production.",
		},
		{
			ID:          "DBG-002",
			Title:       "Debug function dump() found in code",
			Description: "Laravel's dump() function was found. This should not be present in production code.",
			Severity:    "low",
			Category:    "Debug",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "php-files", Pattern: `\bdump\s*\(`},
			},
			Remediation: "Remove all dump() calls before deploying to production.",
		},
		{
			ID:          "DBG-003",
			Title:       "phpinfo() call found",
			Description: "phpinfo() exposes detailed information about the PHP environment, including configuration, loaded modules, and environment variables. This is a serious information disclosure vulnerability.",
			Severity:    "high",
			Category:    "Debug",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "php-files", Pattern: `\bphpinfo\s*\(`},
			},
			Remediation: "Remove all phpinfo() calls immediately.",
		},
		{
			ID:          "DBG-004",
			Title:       "var_dump() call found",
			Description: "var_dump() outputs variable information and should not be present in production code.",
			Severity:    "low",
			Category:    "Debug",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "php-files", Pattern: `\bvar_dump\s*\(`},
			},
			Remediation: "Remove all var_dump() calls before deploying to production.",
		},

		// =====================
		// CRYPTOGRAPHY
		// =====================
		{
			ID:          "CRY-001",
			Title:       "Use of MD5 for hashing",
			Description: "MD5 is a cryptographically broken hash function. Using it for passwords or security-sensitive data is dangerous.",
			Severity:    "medium",
			Category:    "Cryptography",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "php-files", Pattern: `\bmd5\s*\(`},
			},
			Remediation: "Use Laravel's Hash facade (bcrypt/argon2) for passwords, or hash() with SHA-256+ for other purposes.",
		},
		{
			ID:          "CRY-002",
			Title:       "Use of SHA1 for hashing",
			Description: "SHA1 is a cryptographically weak hash function and should not be used for security-sensitive operations.",
			Severity:    "medium",
			Category:    "Cryptography",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "php-files", Pattern: `\bsha1\s*\(`},
			},
			Remediation: "Use SHA-256 or stronger: hash('sha256', $data). For passwords, use Laravel's Hash facade.",
		},
		{
			ID:          "CRY-003",
			Title:       "Use of base64 as encryption",
			Description: "base64_encode/decode is not encryption — it is only encoding. Using it to 'encrypt' sensitive data provides no security.",
			Severity:    "medium",
			Category:    "Cryptography",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "php-files", Pattern: `base64_(encode|decode)\s*\(\s*\$(password|secret|key|token)`},
			},
			Remediation: "Use Laravel's Crypt facade for encryption: Crypt::encrypt($data)",
		},
		{
			ID:          "CRY-004",
			Title:       "Use of weak random number generation",
			Description: "rand() and mt_rand() are not cryptographically secure. Using them for security tokens, passwords, or other security-sensitive values is dangerous.",
			Severity:    "medium",
			Category:    "Cryptography",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "php-files", Pattern: `\b(rand|mt_rand)\s*\(`},
			},
			Remediation: "Use random_bytes() or random_int() for cryptographically secure random values, or Laravel's Str::random().",
		},

		// =====================
		// AUTHENTICATION
		// =====================
		{
			ID:          "AUTH-001",
			Title:       "Route group missing authentication middleware",
			Description: "An API route group was found without authentication middleware. API routes should typically require authentication.",
			Severity:    "medium",
			Category:    "Authentication",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "routes-files", Pattern: `Route::group\s*\(\s*\[`},
			},
			Remediation: "Ensure API routes are protected with appropriate middleware: Route::middleware(['auth:sanctum'])->group(...)",
		},
		{
			ID:          "AUTH-002",
			Title:       "loginUsingId() without verification",
			Description: "loginUsingId() bypasses normal authentication checks. Using it without proper authorization can allow privilege escalation.",
			Severity:    "high",
			Category:    "Authentication",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "php-files", Pattern: `->loginUsingId\s*\(`},
			},
			Remediation: "Ensure loginUsingId() is only called after proper authorization checks.",
		},

		// =====================
		// MASS ASSIGNMENT
		// =====================
		{
			ID:          "MASS-001",
			Title:       "Unguarded model ($guarded = [])",
			Description: "A model with $guarded = [] allows all attributes to be mass-assigned. This can lead to mass assignment vulnerabilities if user input is passed directly to create() or update().",
			Severity:    "high",
			Category:    "Mass Assignment",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "php-files", Pattern: `\$guarded\s*=\s*\[\s*\]`},
			},
			Remediation: "Define $fillable with only the attributes that should be mass-assignable, or use $guarded with specific attributes.",
		},

		// =====================
		// FILE UPLOAD
		// =====================
		{
			ID:          "UPLOAD-001",
			Title:       "File upload without MIME type validation",
			Description: "File uploads are processed without apparent MIME type validation. This can allow attackers to upload malicious files.",
			Severity:    "medium",
			Category:    "File Upload",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "php-files", Pattern: `->store\s*\(|->storeAs\s*\(`},
			},
			Remediation: "Always validate file MIME types and extensions: $request->file('image')->validate(['mimes:jpeg,png,gif', 'max:2048'])",
		},

		// =====================
		// CSRF
		// =====================
		{
			ID:          "CSRF-001",
			Title:       "Blade form missing @csrf directive",
			Description: "A Blade form was found without the @csrf directive. Without CSRF protection, the form is vulnerable to Cross-Site Request Forgery attacks.",
			Severity:    "high",
			Category:    "CSRF",
			Enabled:     true,
			Patterns: []Pattern{
				{Type: "regex", Target: "blade-files", Pattern: `<form[^>]+method=['"](post|POST|put|PUT|patch|PATCH|delete|DELETE)['"]`},
			},
			Remediation: "Add @csrf inside all forms: <form method='POST'>@csrf...</form>",
		},
	}
}
