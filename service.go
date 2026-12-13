package admin

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/session"
	"go.laravel.com/web"
)

// Service is the unified admin facade and Laravel Package composing user management,
// bans, session-backed impersonation, append-only audit logs, and runtime diagnostics.
type Service struct {
	configure       []func(*Config)
	mu              sync.RWMutex
	banMu           sync.Mutex
	pendingBanClear map[string]struct{}
	cfg             Config
	users           UserStore
	bans            BanStore
	audit           *AuditLog
	impersonation   *ImpersonationManager
	diagnostics     *Diagnostics
	now             func() time.Time
}

var _ laravel.Package = (*Service)(nil)

// New creates an admin Laravel package. Each configure callback runs after reading
// ADMIN_* environment variables during Register.
func New(configure ...func(*Config)) *Service {
	return &Service{configure: configure}
}

// NewService creates a standalone validated admin *Service without a Laravel application.
func NewService(cfg Config) (*Service, error) {
	s := &Service{}
	if err := s.init(cfg, nil); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Service) init(cfg Config, envLookup func(string) (string, bool)) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	users := cfg.UserStore
	if users == nil {
		users = NewMemoryUserStore()
	}
	bans := cfg.BanStore
	if bans == nil {
		bans = NewMemoryBanStore()
	}
	audit, err := NewAuditLog(cfg, cfg.AuditStore)
	if err != nil {
		return err
	}
	imp, err := NewImpersonationManager(cfg)
	if err != nil {
		return err
	}
	diag := NewDiagnostics(cfg.AppVersion, cfg.AppEnv, cfg.DBPinger)
	if envLookup != nil {
		diag = diag.WithEnvLookup(envLookup)
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	s.mu.Lock()
	s.cfg = cloneConfig(cfg)
	s.users = users
	s.bans = bans
	s.audit = audit
	s.impersonation = imp
	s.diagnostics = diag
	s.now = nowFn
	s.mu.Unlock()
	return nil
}

// Register installs admin in a Laravel application, reading ADMIN_* env variables,
// validating configuration at startup, and binding *Service into app.Services.
func (s *Service) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := DefaultConfig()
	cfg.ImpersonationTTL = time.Duration(env.Int("ADMIN_IMPERSONATION_TTL_SECS", int(DefaultImpersonationTTL/time.Second))) * time.Second
	cfg.MinImpersonationTTL = time.Duration(env.Int("ADMIN_IMPERSONATION_MIN_TTL_SECS", int(DefaultMinImpersonationTTL/time.Second))) * time.Second
	cfg.MaxImpersonationTTL = time.Duration(env.Int("ADMIN_IMPERSONATION_MAX_TTL_SECS", int(DefaultMaxImpersonationTTL/time.Second))) * time.Second
	cfg.ImpersonationSessionKey = env.String("ADMIN_IMPERSONATION_SESSION_KEY", DefaultImpersonationSessionKey)
	cfg.SessionUserIDKey = env.String("ADMIN_SESSION_USER_ID_KEY", DefaultSessionUserIDKey)
	if list := env.List("ADMIN_BAN_EXEMPT_PATHS"); len(list) > 0 {
		cfg.BanExemptPaths = list
	}
	cfg.BanRedirectURL = env.String("ADMIN_BAN_REDIRECT_URL", "")
	cfg.AuditMaxSnapshotBytes = env.Int("ADMIN_AUDIT_MAX_SNAPSHOT_BYTES", DefaultAuditMaxSnapshotBytes)
	cfg.AuditDefaultPageSize = env.Int("ADMIN_AUDIT_DEFAULT_PAGE_SIZE", DefaultAuditPageSize)
	cfg.AuditMaxPageSize = env.Int("ADMIN_AUDIT_MAX_PAGE_SIZE", DefaultAuditMaxPageSize)

	if appCfg := app.Config(); appCfg != nil && appCfg.App.Env != "" {
		cfg.AppEnv = string(appCfg.App.Env)
	}

	for _, change := range s.configure {
		if change != nil {
			change(&cfg)
		}
	}

	if err := s.init(cfg, env.Lookup); err != nil {
		return err
	}
	app.Services(s)
	return nil
}

// From returns the admin *Service registered with ctx's Laravel application.
func From(ctx context.Context) *Service {
	return laravel.ServicesOf[*Service](ctx)
}

func (s *Service) snapshot() (Config, UserStore, BanStore, *AuditLog, *ImpersonationManager, *Diagnostics, func() time.Time) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	nowFn := s.now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return s.cfg, s.users, s.bans, s.audit, s.impersonation, s.diagnostics, nowFn
}

// Config returns a copy of the active admin Config.
func (s *Service) Config() Config {
	cfg, _, _, _, _, _, _ := s.snapshot()
	return cloneConfig(cfg)
}

// Users returns the underlying UserStore.
func (s *Service) Users() UserStore {
	_, users, _, _, _, _, _ := s.snapshot()
	return users
}

// Bans returns the underlying BanStore.
func (s *Service) Bans() BanStore {
	_, _, bans, _, _, _, _ := s.snapshot()
	return bans
}

// Audit returns the append-only AuditLog service.
func (s *Service) Audit() *AuditLog {
	_, _, _, audit, _, _, _ := s.snapshot()
	return audit
}

// Impersonation returns the configured ImpersonationManager.
func (s *Service) Impersonation() *ImpersonationManager {
	_, _, _, _, imp, _, _ := s.snapshot()
	return imp
}

// Diagnostics returns the configured Diagnostics collector.
func (s *Service) Diagnostics() *Diagnostics {
	_, _, _, _, _, diag, _ := s.snapshot()
	return diag
}

// BanMiddleware constructs an EnforceUserBan Laravel middleware backed by this Service's BanStore and Config.
func (s *Service) BanMiddleware() *EnforceUserBan {
	cfg, _, bans, _, _, _, _ := s.snapshot()
	mw := NewEnforceUserBan(bans, cfg)
	mw.onExpired = func(ctx context.Context, userID string, now time.Time) {
		_ = s.reconcileExpiredBan(ctx, userID, now)
	}
	mw.onAllowed = func(ctx context.Context, userID string, now time.Time) {
		if s.hasPendingBanClear(userID) {
			_ = s.reconcileExpiredBan(ctx, userID, now)
		}
	}
	return mw
}

func (s *Service) markPendingBanClearLocked(userID string) {
	if s.pendingBanClear == nil {
		s.pendingBanClear = make(map[string]struct{})
	}
	s.pendingBanClear[userID] = struct{}{}
}

func (s *Service) clearPendingBanClearLocked(userID string) {
	delete(s.pendingBanClear, userID)
}

func (s *Service) hasPendingBanClear(userID string) bool {
	s.banMu.Lock()
	defer s.banMu.Unlock()
	_, ok := s.pendingBanClear[userID]
	return ok
}

func (s *Service) reconcileExpiredBan(ctx context.Context, userID string, now time.Time) error {
	_, users, bans, _, _, _, _ := s.snapshot()
	if users == nil || bans == nil {
		return nil
	}
	s.banMu.Lock()
	defer s.banMu.Unlock()
	// Re-check current ban state under banMu so an expiry cleanup cannot clobber a newer ban.
	rec, ok, err := bans.GetBan(ctx, userID)
	if err != nil {
		s.markPendingBanClearLocked(userID)
		return err
	}
	if ok && rec.IsActive(now) {
		s.clearPendingBanClearLocked(userID)
		return nil
	}
	if _, err := users.UpdateUserBan(ctx, BanRecord{UserID: userID, Banned: false}, now); err != nil && !errors.Is(err, ErrNotFound) {
		s.markPendingBanClearLocked(userID)
		return err
	}
	s.clearPendingBanClearLocked(userID)
	return nil
}

// User search & mutations ------------------------------------------------------------------------

// SearchUsers searches, filters, and paginates users via the configured UserStore.
func (s *Service) SearchUsers(ctx context.Context, query UserSearchQuery) (UserPage, error) {
	_, users, _, _, _, _, nowFn := s.snapshot()
	if mem, ok := users.(*MemoryUserStore); ok {
		return mem.searchUsersAt(ctx, query, nowFn())
	}
	return users.SearchUsers(ctx, query)
}

func checkActorOverTarget(ctx context.Context, cfg Config, users UserStore, actorID string, target User) error {
	if users == nil {
		return nil
	}
	actor, actorFound, err := users.FindUser(ctx, actorID)
	if err != nil {
		return err
	}
	if !actorFound {
		return nil
	}
	actorRank, aOk := cfg.roleRank(actor.Role)
	targetRank, tOk := cfg.roleRank(target.Role)
	if !aOk || !tOk || targetRank >= actorRank {
		return ErrHigherRoleTarget
	}
	return nil
}

// SetUserRole updates targetID's role, enforces role-hierarchy safety when actor exists in UserStore,
// and appends an immutable audit log entry.
func (s *Service) SetUserRole(ctx context.Context, actorID, targetID, newRole, reason string) (User, error) {
	cfg, users, _, audit, _, _, nowFn := s.snapshot()
	if err := validateStrictID("actor_id", actorID, maxIDLen); err != nil {
		return User{}, err
	}
	if err := validateStrictID("target_id", targetID, maxIDLen); err != nil {
		return User{}, err
	}
	if err := validateStrictID("role", newRole, 64); err != nil {
		return User{}, err
	}
	cleanReason, err := validateOptionalReason("reason", reason)
	if err != nil {
		return User{}, err
	}
	if actorID == targetID {
		return User{}, &Error{Kind: ErrKindForbidden, Message: "administrators cannot modify their own role"}
	}

	cleanRole := strings.TrimSpace(newRole)
	now := nowFn()

	var (
		prevRole string
		updated  User
	)
	if atomicStore, ok := users.(AtomicRoleUpdater); ok {
		prevRole, updated, err = atomicStore.UpdateUserRoleChecked(ctx, actorID, targetID, cleanRole, now, cfg.roleRank)
		if err != nil {
			return User{}, err
		}
	} else {
		target, ok, err := users.FindUser(ctx, targetID)
		if err != nil {
			return User{}, err
		}
		if !ok {
			return User{}, ErrNotFound
		}
		actor, actorFound, err := users.FindUser(ctx, actorID)
		if err != nil {
			return User{}, err
		}
		if actorFound {
			actorRank, aOk := cfg.roleRank(actor.Role)
			targetRank, tOk := cfg.roleRank(target.Role)
			newRank, nOk := cfg.roleRank(cleanRole)
			if !aOk || !tOk || !nOk || targetRank >= actorRank || newRank > actorRank {
				return User{}, ErrHigherRoleTarget
			}
		}
		prevRole = target.Role
		updated, err = users.UpdateUserRole(ctx, targetID, cleanRole, now)
		if err != nil {
			return User{}, err
		}
	}

	if _, err := audit.Record(ctx, NewAuditEntry{
		ActorID:    actorID,
		Action:     "user.role.update",
		TargetType: "user",
		TargetID:   targetID,
		Reason:     cleanReason,
		Snapshot: map[string]any{
			"previousRole": prevRole,
			"newRole":      updated.Role,
		},
	}); err != nil {
		return updated, err
	}
	return updated, nil
}

// SetUserPlan updates targetID's subscription plan and appends an immutable audit log entry.
func (s *Service) SetUserPlan(ctx context.Context, actorID, targetID, newPlan, reason string) (User, error) {
	cfg, users, _, audit, _, _, nowFn := s.snapshot()
	if err := validateStrictID("actor_id", actorID, maxIDLen); err != nil {
		return User{}, err
	}
	if err := validateStrictID("target_id", targetID, maxIDLen); err != nil {
		return User{}, err
	}
	if err := validateStrictID("plan", newPlan, 64); err != nil {
		return User{}, err
	}
	cleanReason, err := validateOptionalReason("reason", reason)
	if err != nil {
		return User{}, err
	}

	cleanPlan := strings.TrimSpace(newPlan)
	now := nowFn()

	var (
		prevPlan string
		updated  User
	)
	if atomicStore, ok := users.(AtomicPlanUpdater); ok {
		prevPlan, updated, err = atomicStore.UpdateUserPlanChecked(ctx, actorID, targetID, cleanPlan, now, cfg.roleRank)
		if err != nil {
			return User{}, err
		}
	} else {
		target, ok, err := users.FindUser(ctx, targetID)
		if err != nil {
			return User{}, err
		}
		if !ok {
			return User{}, ErrNotFound
		}
		if actorID != targetID {
			if err := checkActorOverTarget(ctx, cfg, users, actorID, target); err != nil {
				return User{}, err
			}
		}
		prevPlan = target.Plan
		updated, err = users.UpdateUserPlan(ctx, targetID, cleanPlan, now)
		if err != nil {
			return User{}, err
		}
	}
	if _, err := audit.Record(ctx, NewAuditEntry{
		ActorID:    actorID,
		Action:     "user.plan.update",
		TargetType: "user",
		TargetID:   targetID,
		Reason:     cleanReason,
		Snapshot: map[string]any{
			"previousPlan": prevPlan,
			"newPlan":      updated.Plan,
		},
	}); err != nil {
		return updated, err
	}
	return updated, nil
}

// BanUser bans targetID permanently (expiresAt == nil) or until expiresAt, syncs UserStore if present,
// enforces self-ban and role-hierarchy safety when actorID is present, and records an immutable audit entry.
func (s *Service) BanUser(ctx context.Context, actorID, targetID, reason string, expiresAt *time.Time) (BanRecord, error) {
	cfg, users, bans, audit, _, _, nowFn := s.snapshot()
	if err := validateStrictID("user_id", targetID, maxIDLen); err != nil {
		return BanRecord{}, err
	}
	if actorID != "" {
		if err := validateStrictID("actor_id", actorID, maxIDLen); err != nil {
			return BanRecord{}, err
		}
		if actorID == targetID {
			return BanRecord{}, &Error{Kind: ErrKindForbidden, Message: "administrators cannot ban themselves"}
		}
	}
	cleanReason, err := validateOptionalReason("ban_reason", reason)
	if err != nil {
		return BanRecord{}, err
	}
	if expiresAt != nil && expiresAt.Unix() <= 0 {
		return BanRecord{}, invalidInput("ban_expires_at must be a positive timestamp")
	}

	if actorID != "" && users != nil {
		target, found, err := users.FindUser(ctx, targetID)
		if err != nil {
			return BanRecord{}, err
		}
		if found {
			if err := checkActorOverTarget(ctx, cfg, users, actorID, target); err != nil {
				return BanRecord{}, err
			}
		}
	}

	now := nowFn()
	rec := BanRecord{
		UserID:       targetID,
		Banned:       true,
		BanReason:    cleanReason,
		BanExpiresAt: cloneTimePtr(expiresAt),
	}

	err = func() error {
		s.banMu.Lock()
		defer s.banMu.Unlock()
		if err := bans.SetBan(ctx, rec, now); err != nil {
			return err
		}
		s.clearPendingBanClearLocked(targetID)
		if users != nil {
			if _, syncErr := users.UpdateUserBan(ctx, rec, now); syncErr != nil && !errors.Is(syncErr, ErrNotFound) {
				return syncErr
			}
		}
		return nil
	}()
	if err != nil {
		return BanRecord{}, err
	}

	if actorID != "" {
		snap := map[string]any{"banned": true}
		if expiresAt != nil {
			snap["expiresAt"] = expiresAt.Unix()
		}
		if _, err := audit.Record(ctx, NewAuditEntry{
			ActorID:    actorID,
			Action:     "user.ban",
			TargetType: "user",
			TargetID:   targetID,
			Reason:     cleanReason,
			Snapshot:   snap,
		}); err != nil {
			return rec, err
		}
	}
	return rec, nil
}

// BanUserFor bans targetID for duration starting from now.
func (s *Service) BanUserFor(ctx context.Context, actorID, targetID, reason string, duration time.Duration) (BanRecord, error) {
	if duration <= 0 {
		return BanRecord{}, invalidInput("duration must be positive")
	}
	_, _, _, _, _, _, nowFn := s.snapshot()
	exp := nowFn().Add(duration)
	return s.BanUser(ctx, actorID, targetID, reason, &exp)
}

// UnbanUser lifts any active ban on targetID and records an audit entry when actorID is non-empty.
func (s *Service) UnbanUser(ctx context.Context, actorID, targetID, reason string) error {
	cfg, users, bans, audit, _, _, nowFn := s.snapshot()
	if err := validateStrictID("user_id", targetID, maxIDLen); err != nil {
		return err
	}
	if actorID != "" {
		if err := validateStrictID("actor_id", actorID, maxIDLen); err != nil {
			return err
		}
		if actorID == targetID {
			return &Error{Kind: ErrKindForbidden, Message: "administrators cannot unban themselves"}
		}
	}
	cleanReason, err := validateOptionalReason("reason", reason)
	if err != nil {
		return err
	}

	if actorID != "" && users != nil {
		target, found, err := users.FindUser(ctx, targetID)
		if err != nil {
			return err
		}
		if found {
			if err := checkActorOverTarget(ctx, cfg, users, actorID, target); err != nil {
				return err
			}
		}
	}

	now := nowFn()
	err = func() error {
		s.banMu.Lock()
		defer s.banMu.Unlock()
		if err := bans.ClearBan(ctx, targetID, now); err != nil {
			return err
		}
		if users != nil {
			if _, syncErr := users.UpdateUserBan(ctx, BanRecord{UserID: targetID, Banned: false}, now); syncErr != nil && !errors.Is(syncErr, ErrNotFound) {
				s.markPendingBanClearLocked(targetID)
				return syncErr
			}
		}
		s.clearPendingBanClearLocked(targetID)
		return nil
	}()
	if err != nil {
		return err
	}

	if actorID != "" {
		if _, err := audit.Record(ctx, NewAuditEntry{
			ActorID:    actorID,
			Action:     "user.unban",
			TargetType: "user",
			TargetID:   targetID,
			Reason:     cleanReason,
			Snapshot:   map[string]any{"banned": false},
		}); err != nil {
			return err
		}
	}
	return nil
}

// CheckBan checks whether userID is banned, automatically clearing expired timed bans
// and reconciling the UserStore ban projection when an expired ban is cleared.
func (s *Service) CheckBan(ctx context.Context, userID string) (BanCheck, error) {
	_, users, bans, _, _, _, nowFn := s.snapshot()
	if err := validateStrictID("user_id", userID, maxIDLen); err != nil {
		return BanCheck{}, err
	}
	now := nowFn()
	var (
		check BanCheck
		err   error
	)
	func() {
		s.banMu.Lock()
		defer s.banMu.Unlock()
		check, err = bans.CheckBan(ctx, userID, now)
		if err != nil || users == nil {
			return
		}
		_, pendingRetry := s.pendingBanClear[userID]
		if check.Status == BanExpiredCleared || (check.Status == BanAllowed && pendingRetry) {
			if _, syncErr := users.UpdateUserBan(ctx, BanRecord{UserID: userID, Banned: false}, now); syncErr != nil && !errors.Is(syncErr, ErrNotFound) {
				s.markPendingBanClearLocked(userID)
				err = syncErr
				return
			}
			s.clearPendingBanClearLocked(userID)
		}
	}()
	return check, err
}

// Impersonation / Audit / Diagnostics delegates --------------------------------------------------

func (s *Service) StartImpersonation(sess *session.Session, adminID, targetID string, opts ...ImpersonationOption) (ImpersonationRecord, error) {
	_, _, _, _, imp, _, _ := s.snapshot()
	return imp.StartImpersonation(sess, adminID, targetID, opts...)
}

func (s *Service) StopImpersonation(sess *session.Session, opts ...ImpersonationOption) (*ImpersonationRecord, error) {
	_, _, _, _, imp, _, _ := s.snapshot()
	return imp.StopImpersonation(sess, opts...)
}

func (s *Service) ActiveImpersonation(sess *session.Session) *ImpersonationRecord {
	_, _, _, _, imp, _, _ := s.snapshot()
	return imp.ActiveImpersonation(sess)
}

func (s *Service) ImpersonationBanner(sess *session.Session) ImpersonationBanner {
	_, _, _, _, imp, _, _ := s.snapshot()
	return imp.Banner(sess)
}

func (s *Service) ImpersonationBannerFromRequest(r *web.Request) ImpersonationBanner {
	_, _, _, _, imp, _, _ := s.snapshot()
	return imp.BannerFromRequest(r)
}

func (s *Service) RecordAudit(ctx context.Context, entry NewAuditEntry) (AuditEntry, error) {
	_, _, _, audit, _, _, _ := s.snapshot()
	return audit.Record(ctx, entry)
}

func (s *Service) QueryAudit(ctx context.Context, query AuditQuery) ([]AuditEntry, error) {
	_, _, _, audit, _, _, _ := s.snapshot()
	return audit.Query(ctx, query)
}

func (s *Service) CollectDiagnostics(ctx context.Context, requirements ...EnvRequirement) RuntimeDiagnostics {
	_, _, _, _, _, diag, _ := s.snapshot()
	return diag.Collect(ctx, requirements...)
}
