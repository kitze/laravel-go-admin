package admin

import (
	"encoding/json"
	"strings"
	"time"

	"go.laravel.com/session"
	"go.laravel.com/web"
)

// ImpersonationRecord holds active impersonation metadata stored inside a Laravel session.
type ImpersonationRecord struct {
	OriginalAdminID   string `json:"originalAdminId"`
	TargetID          string `json:"targetId"`
	OriginalAdminRole string `json:"originalAdminRole,omitempty"`
	TargetRole        string `json:"targetRole,omitempty"`
	StartedAt         int64  `json:"startedAt"`
	ExpiresAt         int64  `json:"expiresAt"`
}

// IsExpired reports whether this impersonation session has expired at now.
func (r ImpersonationRecord) IsExpired(now time.Time) bool {
	return r.ExpiresAt <= now.Unix()
}

// IsActive reports whether this impersonation session is still active at now.
func (r ImpersonationRecord) IsActive(now time.Time) bool {
	return !r.IsExpired(now)
}

func (r ImpersonationRecord) isStructurallyValid() bool {
	return validateStrictID("original_admin_id", r.OriginalAdminID, maxIDLen) == nil &&
		validateStrictID("target_id", r.TargetID, maxIDLen) == nil &&
		r.OriginalAdminID != r.TargetID &&
		r.ExpiresAt > r.StartedAt
}

// ImpersonationBanner is the Inertia/UI-ready camelCase state describing whether the
// current session is actively impersonating another user.
type ImpersonationBanner struct {
	Active            bool   `json:"active"`
	OriginalAdminID   string `json:"originalAdminId,omitempty"`
	TargetID          string `json:"targetId,omitempty"`
	OriginalAdminRole string `json:"originalAdminRole,omitempty"`
	TargetRole        string `json:"targetRole,omitempty"`
	ExpiresAt         *int64 `json:"expiresAt,omitempty"`
}

// ImpersonationOption customizes StartImpersonation calls.
type ImpersonationOption func(*impersonationOptions)

type impersonationOptions struct {
	ttl       time.Duration
	hasTTL    bool
	adminRole string
	targetRole string
	now       *time.Time
}

// WithTTL sets an explicit impersonation lifetime (validated against Config min/max bounds).
func WithTTL(ttl time.Duration) ImpersonationOption {
	return func(o *impersonationOptions) {
		o.ttl = ttl
		o.hasTTL = true
	}
}

// WithRoles supplies the acting admin's role and target user's role so StartImpersonation
// enforces that an admin cannot impersonate a peer or higher-privileged administrator.
func WithRoles(adminRole, targetRole string) ImpersonationOption {
	return func(o *impersonationOptions) {
		o.adminRole = strings.TrimSpace(adminRole)
		o.targetRole = strings.TrimSpace(targetRole)
	}
}

// WithNow overrides the current timestamp (primarily for deterministic testing).
func WithNow(now time.Time) ImpersonationOption {
	return func(o *impersonationOptions) {
		t := now
		o.now = &t
	}
}

// ImpersonationManager manages session-backed admin impersonation with security guards.
type ImpersonationManager struct {
	cfg Config
}

// NewImpersonationManager creates an ImpersonationManager from cfg after validating settings.
func NewImpersonationManager(cfg Config) (*ImpersonationManager, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &ImpersonationManager{cfg: cloneConfig(cfg)}, nil
}

func (m *ImpersonationManager) nowTime(override *time.Time) time.Time {
	if override != nil {
		return *override
	}
	if m.cfg.Now != nil {
		return m.cfg.Now()
	}
	return time.Now().UTC()
}

// StartImpersonation begins impersonating targetID as adminID on sess:
//   - Rejects self-impersonation (422 ErrSelfImpersonation)
//   - Rejects impersonating a peer or higher-role admin when roles are supplied (403 ErrHigherRoleTarget)
//   - Rejects nested impersonation when an active, non-expired impersonation exists (409 ErrNestedImpersonation);
//     expired prior impersonation metadata is automatically cleared first
//   - Regenerates the session ID and CSRF token to prevent session fixation
func (m *ImpersonationManager) StartImpersonation(
	sess *session.Session,
	adminID, targetID string,
	opts ...ImpersonationOption,
) (ImpersonationRecord, error) {
	if err := m.cfg.Validate(); err != nil {
		return ImpersonationRecord{}, err
	}
	if sess == nil {
		return ImpersonationRecord{}, invalidInput("session must not be nil")
	}
	if err := validateStrictID("admin_id", adminID, maxIDLen); err != nil {
		return ImpersonationRecord{}, err
	}
	if err := validateStrictID("target_id", targetID, maxIDLen); err != nil {
		return ImpersonationRecord{}, err
	}
	if adminID == targetID {
		return ImpersonationRecord{}, ErrSelfImpersonation
	}

	var opt impersonationOptions
	for _, fn := range opts {
		if fn != nil {
			fn(&opt)
		}
	}

	// Enforce role hierarchy if roles are provided (fail closed on unknown/missing roles).
	if opt.adminRole != "" || opt.targetRole != "" {
		adminRank, adminKnown := m.cfg.roleRank(opt.adminRole)
		targetRank, targetKnown := m.cfg.roleRank(opt.targetRole)
		if !adminKnown || !targetKnown || targetRank >= adminRank {
			return ImpersonationRecord{}, ErrHigherRoleTarget
		}
	}

	ttl := m.cfg.ImpersonationTTL
	if opt.hasTTL {
		ttl = opt.ttl
	}
	if ttl < m.cfg.MinImpersonationTTL || ttl > m.cfg.MaxImpersonationTTL {
		return ImpersonationRecord{}, invalidInput("ttl must be %s..=%s", m.cfg.MinImpersonationTTL, m.cfg.MaxImpersonationTTL)
	}

	now := m.nowTime(opt.now)
	if m.activeAt(sess, now) != nil {
		return ImpersonationRecord{}, ErrNestedImpersonation
	}

	startedAt := now.Unix()
	expiresAt := now.Add(ttl).Unix()
	record := ImpersonationRecord{
		OriginalAdminID:   adminID,
		TargetID:          targetID,
		OriginalAdminRole: opt.adminRole,
		TargetRole:        opt.targetRole,
		StartedAt:         startedAt,
		ExpiresAt:         expiresAt,
	}

	// Regenerate session ID and CSRF token before persisting impersonation metadata.
	sess.Regenerate()
	sess.RegenerateToken()
	putImpersonationRecord(sess, m.cfg.ImpersonationSessionKey, record)
	return record, nil
}

// StopImpersonation clears impersonation metadata from sess, regenerates session ID + CSRF token,
// and returns the previously active non-expired ImpersonationRecord so the caller can re-authenticate
// OriginalAdminID. Expired or malformed records are cleared and return (nil, nil) to fail closed.
func (m *ImpersonationManager) StopImpersonation(sess *session.Session, opts ...ImpersonationOption) (*ImpersonationRecord, error) {
	if sess == nil {
		return nil, invalidInput("session must not be nil")
	}
	var opt impersonationOptions
	for _, fn := range opts {
		if fn != nil {
			fn(&opt)
		}
	}
	key := m.cfg.ImpersonationSessionKey
	if !sess.Exists(key) {
		return nil, nil
	}

	now := m.nowTime(opt.now)
	rec, ok := readImpersonationRecord(sess, key)
	var active *ImpersonationRecord
	if ok && rec.isStructurallyValid() {
		if rec.IsActive(now) {
			copied := rec
			active = &copied
		} else {
			// Expired impersonation: fail closed by clearing target auth identity too.
			m.clearExpiredImpersonatedIdentity(sess, rec)
		}
	}

	sess.Forget(key)
	sess.Regenerate()
	sess.RegenerateToken()
	return active, nil
}

// ActiveImpersonation returns the currently active impersonation record, automatically forgetting
// expired or malformed metadata.
func (m *ImpersonationManager) ActiveImpersonation(sess *session.Session) *ImpersonationRecord {
	return m.activeAt(sess, m.nowTime(nil))
}

func (m *ImpersonationManager) activeAt(sess *session.Session, now time.Time) *ImpersonationRecord {
	if sess == nil {
		return nil
	}
	key := m.cfg.ImpersonationSessionKey
	if !sess.Exists(key) {
		return nil
	}
	rec, ok := readImpersonationRecord(sess, key)
	if !ok || !rec.isStructurallyValid() {
		sess.Forget(key)
		return nil
	}
	if !rec.IsActive(now) {
		m.clearExpiredImpersonatedIdentity(sess, rec)
		sess.Forget(key)
		sess.Regenerate()
		sess.RegenerateToken()
		return nil
	}
	return &rec
}

func (m *ImpersonationManager) clearExpiredImpersonatedIdentity(sess *session.Session, rec ImpersonationRecord) {
	userKey := m.cfg.SessionUserIDKey
	if userKey == "" {
		userKey = DefaultSessionUserIDKey
	}
	if sess.Exists(userKey) && ExtractSessionUserID(sess, userKey) == rec.TargetID {
		sess.Forget(userKey)
	}
}

// Banner builds the Inertia/UI-ready ImpersonationBanner state for sess.
func (m *ImpersonationManager) Banner(sess *session.Session) ImpersonationBanner {
	rec := m.ActiveImpersonation(sess)
	if rec == nil {
		return ImpersonationBanner{Active: false}
	}
	exp := rec.ExpiresAt
	return ImpersonationBanner{
		Active:            true,
		OriginalAdminID:   rec.OriginalAdminID,
		TargetID:          rec.TargetID,
		OriginalAdminRole: rec.OriginalAdminRole,
		TargetRole:        rec.TargetRole,
		ExpiresAt:         &exp,
	}
}

// BannerFromRequest reads the session from r and builds an ImpersonationBanner
// (returns an inactive banner when the request has no session).
func (m *ImpersonationManager) BannerFromRequest(r *web.Request) ImpersonationBanner {
	if r == nil || !r.HasSession() {
		return ImpersonationBanner{Active: false}
	}
	return m.Banner(r.Session())
}

func putImpersonationRecord(sess *session.Session, key string, rec ImpersonationRecord) {
	// Store as JSON string so Encode()/decode across HTTP requests preserves exact int64 fields cleanly.
	b, err := json.Marshal(rec)
	if err != nil {
		return
	}
	sess.Put(key, string(b))
}

func readImpersonationRecord(sess *session.Session, key string) (ImpersonationRecord, bool) {
	raw := sess.Get(key)
	if raw == nil {
		return ImpersonationRecord{}, false
	}
	switch v := raw.(type) {
	case ImpersonationRecord:
		return v, true
	case *ImpersonationRecord:
		if v == nil {
			return ImpersonationRecord{}, false
		}
		return *v, true
	case string:
		var rec ImpersonationRecord
		if err := json.Unmarshal([]byte(v), &rec); err != nil {
			return ImpersonationRecord{}, false
		}
		return rec, true
	case []byte:
		var rec ImpersonationRecord
		if err := json.Unmarshal(v, &rec); err != nil {
			return ImpersonationRecord{}, false
		}
		return rec, true
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return ImpersonationRecord{}, false
		}
		var rec ImpersonationRecord
		if err := json.Unmarshal(b, &rec); err != nil {
			return ImpersonationRecord{}, false
		}
		return rec, true
	}
}

// Package-level helpers using DefaultConfig().

func defaultImpersonationManager() *ImpersonationManager {
	return &ImpersonationManager{cfg: DefaultConfig()}
}

// StartImpersonation starts impersonation using DefaultConfig() bounds and session key.
func StartImpersonation(sess *session.Session, adminID, targetID string, opts ...ImpersonationOption) (ImpersonationRecord, error) {
	return defaultImpersonationManager().StartImpersonation(sess, adminID, targetID, opts...)
}

// StopImpersonation stops impersonation using DefaultConfig() session key.
func StopImpersonation(sess *session.Session, opts ...ImpersonationOption) (*ImpersonationRecord, error) {
	return defaultImpersonationManager().StopImpersonation(sess, opts...)
}

// ActiveImpersonation reads active impersonation metadata using DefaultConfig() session key.
func ActiveImpersonation(sess *session.Session) *ImpersonationRecord {
	return defaultImpersonationManager().ActiveImpersonation(sess)
}

// ImpersonationBannerState returns the ImpersonationBanner state for sess using DefaultConfig().
func ImpersonationBannerState(sess *session.Session) ImpersonationBanner {
	return defaultImpersonationManager().Banner(sess)
}

// ImpersonationBannerFromRequest returns the ImpersonationBanner state from r using DefaultConfig().
func ImpersonationBannerFromRequest(r *web.Request) ImpersonationBanner {
	return defaultImpersonationManager().BannerFromRequest(r)
}
