// Package admin provides production-ready admin primitives for Laravel Go applications:
//   - User search, filtering, pagination, and role/plan/ban mutations with role-hierarchy guards
//   - Session-backed admin impersonation with self/nested/higher-role guards, expiry auto-clear,
//     session regeneration, and Inertia-ready ImpersonationBanner state
//   - Ban enforcement middleware (EnforceUserBan) with timed-ban auto-clearing and exempt paths
//   - Strictly append-only structured AuditLog with actor/action/target filtering
//   - RuntimeDiagnostics collector (Go version, goroutines, MemStats, uptime, DB ping latency,
//     and redacted environment checklist) plus pure revenue/ops overview aggregation
package admin

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
)

const (
	// DefaultImpersonationSessionKey is the default session key storing active impersonation metadata.
	DefaultImpersonationSessionKey = "_admin.impersonation"

	// DefaultSessionUserIDKey is the default session key holding the authenticated user ID.
	DefaultSessionUserIDKey = "_auth.web.id"

	// DefaultImpersonationTTL is the default impersonation session lifetime (7 days).
	DefaultImpersonationTTL = 7 * 24 * time.Hour

	// DefaultMinImpersonationTTL is the default minimum allowed impersonation TTL (60s).
	DefaultMinImpersonationTTL = 60 * time.Second

	// DefaultMaxImpersonationTTL is the default maximum allowed impersonation TTL (7 days).
	DefaultMaxImpersonationTTL = 7 * 24 * time.Hour

	// AbsoluteMaxImpersonationTTL is the hard ceiling for configured impersonation TTLs (30 days).
	AbsoluteMaxImpersonationTTL = 30 * 24 * time.Hour

	// DefaultAuditMaxSnapshotBytes is the default max JSON byte size for audit snapshots (64 KiB).
	DefaultAuditMaxSnapshotBytes = 64 * 1024
	// MinAuditMaxSnapshotBytes is the minimum configurable audit snapshot limit (1 KiB).
	MinAuditMaxSnapshotBytes = 1024
	// MaxAuditMaxSnapshotBytes is the hard ceiling for audit snapshot size (1 MiB).
	MaxAuditMaxSnapshotBytes = 1024 * 1024

	// DefaultAuditPageSize is the default page size for AuditLog.Query.
	DefaultAuditPageSize = 50
	// DefaultAuditMaxPageSize is the default maximum page size for AuditLog.Query.
	DefaultAuditMaxPageSize = 200
	// AbsoluteMaxAuditPageSize is the hard upper bound for audit log page sizes.
	AbsoluteMaxAuditPageSize = 1000

	maxIDLen         = 128
	maxTargetTypeLen = 64
	maxReasonLen     = 1000
)

// DefaultBanExemptPaths returns request paths exempted from EnforceUserBan by default
// so banned or impersonated users can still sign out or exit impersonation.
func DefaultBanExemptPaths() []string {
	return []string{"/logout", "/admin/impersonation/stop"}
}

// DefaultRoleRanks returns the default role privilege hierarchy used to prevent admins
// from impersonating or modifying peers or higher-privileged administrators.
func DefaultRoleRanks() map[string]int {
	return map[string]int{
		"user":       0,
		"member":     1,
		"support":    10,
		"moderator":  10,
		"admin":      50,
		"superadmin": 100,
		"owner":      100,
	}
}

// ErrorKind categorizes errors returned by the admin package.
type ErrorKind int

const (
	ErrKindSelfImpersonation ErrorKind = iota + 1
	ErrKindNestedImpersonation
	ErrKindHigherRoleTarget
	ErrKindInvalidInput
	ErrKindForbidden
	ErrKindNotFound
	ErrKindInvalidConfig
)

// Sentinel errors for errors.Is checks.
var (
	ErrSelfImpersonation   = &Error{Kind: ErrKindSelfImpersonation, Message: "administrators cannot impersonate themselves"}
	ErrNestedImpersonation = &Error{Kind: ErrKindNestedImpersonation, Message: "an active impersonation session already exists"}
	ErrHigherRoleTarget    = &Error{Kind: ErrKindHigherRoleTarget, Message: "cannot act on a user with equal or higher role privilege"}
	ErrInvalidInput        = &Error{Kind: ErrKindInvalidInput, Message: "invalid admin input"}
	ErrForbidden           = &Error{Kind: ErrKindForbidden, Message: "access denied"}
	ErrNotFound            = &Error{Kind: ErrKindNotFound, Message: "admin resource not found"}
	ErrInvalidConfig       = &Error{Kind: ErrKindInvalidConfig, Message: "invalid admin configuration"}
)

// Error is a typed admin error implementing StatusCode() int for Laravel HTTP rendering.
type Error struct {
	Kind    ErrorKind
	Message string
	Err     error
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return "admin error"
}

func (e *Error) Unwrap() error { return e.Err }

func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Kind == e.Kind
}

// StatusCode maps admin error kinds to HTTP status codes matching laravel-rust-admin.
func (e *Error) StatusCode() int {
	switch e.Kind {
	case ErrKindSelfImpersonation, ErrKindInvalidInput:
		return http.StatusUnprocessableEntity
	case ErrKindNestedImpersonation:
		return http.StatusConflict
	case ErrKindHigherRoleTarget, ErrKindForbidden:
		return http.StatusForbidden
	case ErrKindNotFound:
		return http.StatusNotFound
	default:
		return http.StatusInternalServerError
	}
}

func invalidInput(format string, args ...any) error {
	return &Error{Kind: ErrKindInvalidInput, Message: "invalid admin input: " + fmt.Sprintf(format, args...)}
}

func invalidConfig(format string, args ...any) error {
	return &Error{Kind: ErrKindInvalidConfig, Message: "invalid admin configuration: " + fmt.Sprintf(format, args...)}
}

// Config configures the admin Laravel package and Service.
type Config struct {
	ImpersonationTTL        time.Duration
	MinImpersonationTTL     time.Duration
	MaxImpersonationTTL     time.Duration
	ImpersonationSessionKey string
	SessionUserIDKey        string
	BanExemptPaths          []string
	BanRedirectURL          string
	AuditMaxSnapshotBytes   int
	AuditDefaultPageSize    int
	AuditMaxPageSize        int
	RoleRanks               map[string]int
	AppVersion              string
	AppEnv                  string

	// Pluggable backends (default to race-free in-memory stores when nil).
	UserStore  UserStore
	BanStore   BanStore
	AuditStore AuditStore
	DBPinger   DBPinger
	Now        func() time.Time
}

// DefaultConfig returns a valid Config populated with defaults matching laravel-rust-admin.
func DefaultConfig() Config {
	return Config{
		ImpersonationTTL:        DefaultImpersonationTTL,
		MinImpersonationTTL:     DefaultMinImpersonationTTL,
		MaxImpersonationTTL:     DefaultMaxImpersonationTTL,
		ImpersonationSessionKey: DefaultImpersonationSessionKey,
		SessionUserIDKey:        DefaultSessionUserIDKey,
		BanExemptPaths:          DefaultBanExemptPaths(),
		AuditMaxSnapshotBytes:   DefaultAuditMaxSnapshotBytes,
		AuditDefaultPageSize:    DefaultAuditPageSize,
		AuditMaxPageSize:        DefaultAuditMaxPageSize,
		RoleRanks:               DefaultRoleRanks(),
		AppVersion:              "0.1.0",
		AppEnv:                  "local",
	}
}

// String redacts query parameters and external URLs in BanRedirectURL.
func (c Config) String() string {
	return fmt.Sprintf(
		"Config{ImpersonationTTL:%s, SessionKey:%q, BanRedirectURL:%q, AuditMaxSnapshotBytes:%d}",
		c.ImpersonationTTL,
		c.ImpersonationSessionKey,
		sanitizeRedirectForDebug(c.BanRedirectURL),
		c.AuditMaxSnapshotBytes,
	)
}

func (c Config) GoString() string { return c.String() }

// Validate checks all configuration bounds and security invariants.
func (c Config) Validate() error {
	if c.MinImpersonationTTL < time.Second {
		return invalidConfig("MinImpersonationTTL must be >= 1s")
	}
	if c.MaxImpersonationTTL > AbsoluteMaxImpersonationTTL {
		return invalidConfig("MaxImpersonationTTL must be <= %s", AbsoluteMaxImpersonationTTL)
	}
	if c.MinImpersonationTTL > c.MaxImpersonationTTL {
		return invalidConfig("MinImpersonationTTL must be <= MaxImpersonationTTL")
	}
	if c.ImpersonationTTL < c.MinImpersonationTTL || c.ImpersonationTTL > c.MaxImpersonationTTL {
		return invalidConfig("ImpersonationTTL must be %s..=%s", c.MinImpersonationTTL, c.MaxImpersonationTTL)
	}
	if err := validateSessionKey("ImpersonationSessionKey", c.ImpersonationSessionKey); err != nil {
		return err
	}
	if err := validateSessionKey("SessionUserIDKey", c.SessionUserIDKey); err != nil {
		return err
	}
	if strings.TrimSpace(c.BanRedirectURL) != "" {
		if err := validateSafeRedirectPath(c.BanRedirectURL); err != nil {
			return err
		}
	}
	if c.AuditMaxSnapshotBytes < MinAuditMaxSnapshotBytes || c.AuditMaxSnapshotBytes > MaxAuditMaxSnapshotBytes {
		return invalidConfig("AuditMaxSnapshotBytes must be %d..=%d", MinAuditMaxSnapshotBytes, MaxAuditMaxSnapshotBytes)
	}
	if c.AuditDefaultPageSize <= 0 || c.AuditMaxPageSize <= 0 ||
		c.AuditMaxPageSize > AbsoluteMaxAuditPageSize ||
		c.AuditDefaultPageSize > c.AuditMaxPageSize {
		return invalidConfig("audit page sizes must satisfy 1 <= default <= max <= %d", AbsoluteMaxAuditPageSize)
	}
	return nil
}

// ValidatedBanRedirectURL returns a trimmed root-relative redirect path if safe, else "".
func (c Config) ValidatedBanRedirectURL() string {
	trimmed := strings.TrimSpace(c.BanRedirectURL)
	if trimmed == "" || validateSafeRedirectPath(trimmed) != nil {
		return ""
	}
	return trimmed
}

func cloneConfig(c Config) Config {
	if c.RoleRanks != nil {
		c.RoleRanks = maps.Clone(c.RoleRanks)
	}
	if c.BanExemptPaths != nil {
		c.BanExemptPaths = slices.Clone(c.BanExemptPaths)
	}
	return c
}

func (c Config) roleRank(role string) (int, bool) {
	ranks := c.RoleRanks
	if len(ranks) == 0 {
		ranks = DefaultRoleRanks()
	}
	r, ok := ranks[strings.ToLower(strings.TrimSpace(role))]
	return r, ok
}

func validateStrictID(label, value string, maxLen int) error {
	if value == "" || len(value) > maxLen {
		return invalidInput("%s must be 1..=%d bytes", label, maxLen)
	}
	if strings.TrimSpace(value) != value {
		return invalidInput("%s must not contain leading/trailing whitespace", label)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return invalidInput("%s must not contain control characters", label)
		}
	}
	return nil
}

func validateOptionalReason(label, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > maxReasonLen {
		return "", invalidInput("%s must not exceed %d bytes", label, maxReasonLen)
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return "", invalidInput("%s must not contain control characters", label)
		}
	}
	return trimmed, nil
}

func validateSessionKey(label, key string) error {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" || trimmed != key || len(trimmed) > 128 ||
		strings.HasPrefix(trimmed, ".") || strings.HasSuffix(trimmed, ".") ||
		strings.Contains(trimmed, "..") {
		return invalidConfig("invalid %s: must be a clean dot-delimited key", label)
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return invalidConfig("invalid %s: must not contain whitespace or control characters", label)
		}
	}
	return nil
}

func validateSafeRedirectPath(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/\\") {
		return invalidConfig("BanRedirectURL must be a clean root-relative path like '/banned'")
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return invalidConfig("BanRedirectURL must not contain whitespace or control characters")
		}
	}
	return nil
}

func sanitizeRedirectForDebug(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if path, _, hasQuery := strings.Cut(trimmed, "?"); hasQuery {
		return path + "?[REDACTED]"
	}
	if strings.Contains(trimmed, "://") {
		return "[REDACTED_URL]"
	}
	return trimmed
}
