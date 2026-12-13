package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.laravel.com/session"
	"go.laravel.com/web"
)

// User is the admin-facing projection of an application user record.
type User struct {
	ID           string         `json:"id"`
	Email        string         `json:"email"`
	Name         string         `json:"name"`
	Role         string         `json:"role"`
	Plan         string         `json:"plan"`
	Banned       bool           `json:"banned"`
	BanReason    string         `json:"banReason,omitempty"`
	BanExpiresAt *time.Time     `json:"banExpiresAt,omitempty"`
	CreatedAt    time.Time      `json:"createdAt"`
	UpdatedAt    time.Time      `json:"updatedAt"`
	Metadata     map[string]any `json:"metadata,omitempty"`
}

// UserSearchQuery filters and paginates admin user listings.
type UserSearchQuery struct {
	Query   string `json:"query,omitempty"`
	Role    string `json:"role,omitempty"`
	Plan    string `json:"plan,omitempty"`
	Banned  *bool  `json:"banned,omitempty"`
	Page    int    `json:"page,omitempty"`
	PerPage int    `json:"perPage,omitempty"`
	SortBy  string `json:"sortBy,omitempty"`
	SortDir string `json:"sortDir,omitempty"`
}

// Normalize clamps Page, PerPage, and SortDir to safe deterministic bounds.
func (q UserSearchQuery) Normalize(defaultPerPage, maxPerPage int) UserSearchQuery {
	if defaultPerPage <= 0 {
		defaultPerPage = 25
	}
	if maxPerPage < defaultPerPage {
		maxPerPage = defaultPerPage
	}
	if q.Page < 1 {
		q.Page = 1
	}
	if q.PerPage <= 0 {
		q.PerPage = defaultPerPage
	}
	if q.PerPage > maxPerPage {
		q.PerPage = maxPerPage
	}
	q.Query = strings.TrimSpace(q.Query)
	q.Role = strings.TrimSpace(q.Role)
	q.Plan = strings.TrimSpace(q.Plan)
	q.SortBy = strings.ToLower(strings.TrimSpace(q.SortBy))
	q.SortDir = strings.ToLower(strings.TrimSpace(q.SortDir))
	if q.SortDir != "asc" && q.SortDir != "desc" {
		q.SortDir = "desc"
	}
	return q
}

// Offset returns the 0-based SQL/slice offset for this normalized query, saturating on overflow.
func (q UserSearchQuery) Offset() int {
	if q.Page <= 1 || q.PerPage <= 0 {
		return 0
	}
	pages := q.Page - 1
	if pages > math.MaxInt/q.PerPage {
		return math.MaxInt
	}
	return pages * q.PerPage
}

// UserPage is a paginated slice of admin User records.
type UserPage struct {
	Items     []User `json:"items"`
	Page      int    `json:"page"`
	PerPage   int    `json:"perPage"`
	Total     int    `json:"total"`
	PageCount int    `json:"pageCount"`
	HasPrev   bool   `json:"hasPrev"`
	HasNext   bool   `json:"hasNext"`
}

// UserStore defines pluggable user lookup, search, and role/plan/ban mutation persistence.
type UserStore interface {
	SearchUsers(ctx context.Context, query UserSearchQuery) (UserPage, error)
	FindUser(ctx context.Context, userID string) (User, bool, error)
	UpdateUserRole(ctx context.Context, userID, role string, now time.Time) (User, error)
	UpdateUserPlan(ctx context.Context, userID, plan string, now time.Time) (User, error)
	UpdateUserBan(ctx context.Context, record BanRecord, now time.Time) (User, error)
}

// MemoryUserStore is a race-free in-memory UserStore implementation for tests and local apps.
type MemoryUserStore struct {
	mu    sync.RWMutex
	users map[string]User
}

// NewMemoryUserStore creates an empty race-free MemoryUserStore.
func NewMemoryUserStore(initial ...User) *MemoryUserStore {
	s := &MemoryUserStore{users: make(map[string]User, len(initial))}
	for _, u := range initial {
		s.PutUser(u)
	}
	return s
}

// PutUser inserts or replaces a user in MemoryUserStore.
func (m *MemoryUserStore) PutUser(u User) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.users[u.ID] = cloneUser(u)
}

func (m *MemoryUserStore) FindUser(_ context.Context, userID string) (User, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.users[userID]
	if !ok {
		return User{}, false, nil
	}
	return cloneUser(u), true, nil
}

func (m *MemoryUserStore) SearchUsers(ctx context.Context, rawQuery UserSearchQuery) (UserPage, error) {
	return m.searchUsersAt(ctx, rawQuery, time.Now().UTC())
}

func (m *MemoryUserStore) searchUsersAt(ctx context.Context, rawQuery UserSearchQuery, now time.Time) (UserPage, error) {
	if err := ctx.Err(); err != nil {
		return UserPage{}, err
	}
	q := rawQuery.Normalize(25, 200)
	needle := strings.ToLower(q.Query)

	m.mu.RLock()
	var matched []User
	iter := 0
	for _, u := range m.users {
		if iter&255 == 255 {
			if err := ctx.Err(); err != nil {
				m.mu.RUnlock()
				return UserPage{}, err
			}
		}
		iter++
		if q.Role != "" && !strings.EqualFold(u.Role, q.Role) {
			continue
		}
		if q.Plan != "" && !strings.EqualFold(u.Plan, q.Plan) {
			continue
		}
		effectiveBanned := u.Banned && (u.BanExpiresAt == nil || u.BanExpiresAt.After(now))
		if q.Banned != nil && effectiveBanned != *q.Banned {
			continue
		}
		if needle != "" {
			if !strings.Contains(strings.ToLower(u.ID), needle) &&
				!strings.Contains(strings.ToLower(u.Email), needle) &&
				!strings.Contains(strings.ToLower(u.Name), needle) {
				continue
			}
		}
		if u.Banned && !effectiveBanned {
			u.Banned = false
			u.BanReason = ""
			u.BanExpiresAt = nil
		}
		matched = append(matched, u)
	}
	m.mu.RUnlock()

	if err := ctx.Err(); err != nil {
		return UserPage{}, err
	}

	sort.Slice(matched, func(i, j int) bool {
		var cmp int
		switch q.SortBy {
		case "email":
			cmp = strings.Compare(strings.ToLower(matched[i].Email), strings.ToLower(matched[j].Email))
		case "name":
			cmp = strings.Compare(strings.ToLower(matched[i].Name), strings.ToLower(matched[j].Name))
		case "role":
			cmp = strings.Compare(strings.ToLower(matched[i].Role), strings.ToLower(matched[j].Role))
		case "plan":
			cmp = strings.Compare(strings.ToLower(matched[i].Plan), strings.ToLower(matched[j].Plan))
		default:
			if matched[i].CreatedAt.Before(matched[j].CreatedAt) {
				cmp = -1
			} else if matched[i].CreatedAt.After(matched[j].CreatedAt) {
				cmp = 1
			}
		}
		if cmp == 0 {
			return matched[i].ID < matched[j].ID
		}
		if q.SortDir == "asc" {
			return cmp < 0
		}
		return cmp > 0
	})

	total := len(matched)
	pageCount := (total + q.PerPage - 1) / q.PerPage
	if pageCount < 1 {
		pageCount = 1
	}
	page := q.Page
	if page > pageCount {
		page = pageCount
	}
	start := (page - 1) * q.PerPage
	end := start + q.PerPage
	if start > total {
		start = total
	}
	if end > total {
		end = total
	}
	items := make([]User, end-start)
	for i := start; i < end; i++ {
		items[i-start] = cloneUser(matched[i])
	}

	return UserPage{
		Items:     items,
		Page:      page,
		PerPage:   q.PerPage,
		Total:     total,
		PageCount: pageCount,
		HasPrev:   page > 1,
		HasNext:   page < pageCount,
	}, nil
}

// AtomicPlanUpdater is an optional UserStore extension that verifies actor/target
// role hierarchy and updates the target's plan atomically under a single lock/transaction,
// returning the exact previous plan for audit logging.
type AtomicPlanUpdater interface {
	UpdateUserPlanChecked(
		ctx context.Context,
		actorID, targetID, newPlan string,
		now time.Time,
		roleRank func(string) (int, bool),
	) (previousPlan string, updated User, err error)
}

func (m *MemoryUserStore) UpdateUserPlanChecked(
	_ context.Context,
	actorID, targetID, newPlan string,
	now time.Time,
	roleRank func(string) (int, bool),
) (string, User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	target, ok := m.users[targetID]
	if !ok {
		return "", User{}, ErrNotFound
	}
	if actorID != targetID {
		if actor, actorFound := m.users[actorID]; actorFound && roleRank != nil {
			actorRank, aOk := roleRank(actor.Role)
			targetRank, tOk := roleRank(target.Role)
			if !aOk || !tOk || targetRank >= actorRank {
				return "", User{}, ErrHigherRoleTarget
			}
		}
	}

	prevPlan := target.Plan
	target.Plan = newPlan
	target.UpdatedAt = now
	m.users[targetID] = target
	return prevPlan, cloneUser(target), nil
}

// AtomicRoleUpdater is an optional UserStore extension that verifies actor/target
// role hierarchy and updates the target's role atomically under a single lock/transaction.
type AtomicRoleUpdater interface {
	UpdateUserRoleChecked(
		ctx context.Context,
		actorID, targetID, newRole string,
		now time.Time,
		roleRank func(string) (int, bool),
	) (previousRole string, updated User, err error)
}

func (m *MemoryUserStore) UpdateUserRoleChecked(
	_ context.Context,
	actorID, targetID, newRole string,
	now time.Time,
	roleRank func(string) (int, bool),
) (string, User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	target, ok := m.users[targetID]
	if !ok {
		return "", User{}, ErrNotFound
	}
	if actor, actorFound := m.users[actorID]; actorFound && roleRank != nil {
		actorRank, aOk := roleRank(actor.Role)
		targetRank, tOk := roleRank(target.Role)
		newRank, nOk := roleRank(newRole)
		if !aOk || !tOk || !nOk || targetRank >= actorRank || newRank > actorRank {
			return "", User{}, ErrHigherRoleTarget
		}
	}

	prevRole := target.Role
	target.Role = newRole
	target.UpdatedAt = now
	m.users[targetID] = target
	return prevRole, cloneUser(target), nil
}

func (m *MemoryUserStore) UpdateUserRole(_ context.Context, userID, role string, now time.Time) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return User{}, ErrNotFound
	}
	u.Role = role
	u.UpdatedAt = now
	m.users[userID] = u
	return cloneUser(u), nil
}

func (m *MemoryUserStore) UpdateUserPlan(_ context.Context, userID, plan string, now time.Time) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return User{}, ErrNotFound
	}
	u.Plan = plan
	u.UpdatedAt = now
	m.users[userID] = u
	return cloneUser(u), nil
}

func (m *MemoryUserStore) UpdateUserBan(_ context.Context, record BanRecord, now time.Time) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[record.UserID]
	if !ok {
		return User{}, ErrNotFound
	}
	u.Banned = record.Banned
	u.BanReason = record.BanReason
	u.BanExpiresAt = cloneTimePtr(record.BanExpiresAt)
	u.UpdatedAt = now
	m.users[record.UserID] = u
	return cloneUser(u), nil
}

// Bans -------------------------------------------------------------------------------------------

// BanRecord represents a user's ban state.
type BanRecord struct {
	UserID       string     `json:"userId"`
	Banned       bool       `json:"banned"`
	BanReason    string     `json:"banReason,omitempty"`
	BanExpiresAt *time.Time `json:"banExpiresAt,omitempty"`
}

// IsPermanent reports whether the user has an active ban with no expiration time.
func (b BanRecord) IsPermanent() bool {
	return b.Banned && b.BanExpiresAt == nil
}

// IsActive reports whether the ban is currently active at now.
// Timed bans expire at the exact boundary ts <= now.
func (b BanRecord) IsActive(now time.Time) bool {
	if !b.Banned {
		return false
	}
	if b.BanExpiresAt == nil {
		return true
	}
	return b.BanExpiresAt.After(now)
}

// IsExpired reports whether the ban is a timed ban whose expiry has elapsed at now.
func (b BanRecord) IsExpired(now time.Time) bool {
	if !b.Banned || b.BanExpiresAt == nil {
		return false
	}
	return !b.BanExpiresAt.After(now)
}

// BanStatus summarizes the outcome of checking a user's ban status.
type BanStatus string

const (
	BanAllowed        BanStatus = "allowed"
	BanExpiredCleared BanStatus = "expired_cleared"
	BanBanned         BanStatus = "banned"
)

// BanCheck pairs a BanStatus with the active BanRecord when Status == BanBanned.
type BanCheck struct {
	Status BanStatus
	Record *BanRecord
}

func (c BanCheck) IsBanned() bool  { return c.Status == BanBanned }
func (c BanCheck) IsAllowed() bool { return !c.IsBanned() }

// BanStore defines persistence for user bans with automatic expiry clearing.
type BanStore interface {
	GetBan(ctx context.Context, userID string) (BanRecord, bool, error)
	SetBan(ctx context.Context, record BanRecord, now time.Time) error
	ClearBan(ctx context.Context, userID string, now time.Time) error
	CheckBan(ctx context.Context, userID string, now time.Time) (BanCheck, error)
}

// MemoryBanStore is a race-free in-memory BanStore implementation.
type MemoryBanStore struct {
	mu   sync.Mutex
	bans map[string]BanRecord
}

// NewMemoryBanStore creates an empty race-free MemoryBanStore.
func NewMemoryBanStore() *MemoryBanStore {
	return &MemoryBanStore{bans: make(map[string]BanRecord)}
}

func (m *MemoryBanStore) GetBan(_ context.Context, userID string) (BanRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.bans[userID]
	if !ok {
		return BanRecord{}, false, nil
	}
	rec.BanExpiresAt = cloneTimePtr(rec.BanExpiresAt)
	return rec, true, nil
}

func (m *MemoryBanStore) SetBan(_ context.Context, record BanRecord, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	record.BanExpiresAt = cloneTimePtr(record.BanExpiresAt)
	m.bans[record.UserID] = record
	return nil
}

func (m *MemoryBanStore) ClearBan(_ context.Context, userID string, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.bans, userID)
	return nil
}

func (m *MemoryBanStore) CheckBan(_ context.Context, userID string, now time.Time) (BanCheck, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.bans[userID]
	if !ok || !rec.Banned {
		return BanCheck{Status: BanAllowed}, nil
	}
	if rec.IsExpired(now) {
		delete(m.bans, userID)
		return BanCheck{Status: BanExpiredCleared}, nil
	}
	copied := rec
	copied.BanExpiresAt = cloneTimePtr(rec.BanExpiresAt)
	return BanCheck{Status: BanBanned, Record: &copied}, nil
}

// BannedResponse is the JSON body returned with 403 Forbidden to JSON API clients.
type BannedResponse struct {
	Error     string `json:"error"`
	Reason    string `json:"reason,omitempty"`
	ExpiresAt *int64 `json:"expiresAt"`
}

// ExtractSessionUserID reads an authenticated user ID (string or numeric) from sess at key.
func ExtractSessionUserID(sess *session.Session, key string) string {
	if sess == nil {
		return ""
	}
	raw := sess.Get(key)
	if raw == nil {
		return ""
	}
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v)
	case int:
		return strconv.Itoa(v)
	case int64:
		return strconv.FormatInt(v, 10)
	case uint64:
		return strconv.FormatUint(v, 10)
	case float64:
		return strconv.FormatInt(int64(v), 10)
	case json.Number:
		return v.String()
	default:
		return strings.TrimSpace(fmt.Sprint(v))
	}
}

// EnforceUserBan is a Laravel web.Middleware that enforces active bans, auto-clears expired
// timed bans, and skips exempt paths (e.g. /logout, /admin/impersonation/stop).
type EnforceUserBan struct {
	store            BanStore
	resolver         func(r *web.Request) (string, error)
	onExpired        func(ctx context.Context, userID string, now time.Time)
	onAllowed        func(ctx context.Context, userID string, now time.Time)
	sessionUserIDKey string
	exemptPaths      []string
	redirectURL      string
	now              func() time.Time
}

var _ web.Middleware = (*EnforceUserBan)(nil)

// NewEnforceUserBan creates ban enforcement middleware backed by store and cfg.
func NewEnforceUserBan(store BanStore, cfg Config) *EnforceUserBan {
	key := cfg.SessionUserIDKey
	if key == "" {
		key = DefaultSessionUserIDKey
	}
	exempt := cfg.BanExemptPaths
	if exempt == nil {
		exempt = DefaultBanExemptPaths()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &EnforceUserBan{
		store:            store,
		sessionUserIDKey: key,
		exemptPaths:      append([]string(nil), exempt...),
		redirectURL:      cfg.ValidatedBanRedirectURL(),
		now:              nowFn,
	}
}

// WithUserIDResolver overrides how the current user ID is extracted from a request.
func (m *EnforceUserBan) WithUserIDResolver(fn func(r *web.Request) (string, error)) *EnforceUserBan {
	copied := *m
	copied.resolver = fn
	return &copied
}

// AddExemptPath returns a copy of m with path appended to the exempt list (exact or "/*").
func (m *EnforceUserBan) AddExemptPath(path string) *EnforceUserBan {
	copied := *m
	copied.exemptPaths = append(append([]string(nil), m.exemptPaths...), path)
	return &copied
}

// WithRedirectURL returns a copy of m redirecting banned non-JSON requests to a validated root-relative path.
// External or malformed URLs are ignored to prevent open redirects.
func (m *EnforceUserBan) WithRedirectURL(url string) *EnforceUserBan {
	copied := *m
	if validateSafeRedirectPath(url) == nil {
		copied.redirectURL = strings.TrimSpace(url)
	} else {
		copied.redirectURL = ""
	}
	return &copied
}

func (m *EnforceUserBan) Handle(r *web.Request, next web.Next) *web.Response {
	if m.store == nil || m.isExempt(r.URL.Path) {
		return next(r)
	}

	var (
		userID string
		err    error
	)
	if m.resolver != nil {
		userID, err = m.resolver(r)
		if err != nil {
			return web.Fail(err)
		}
	} else if r.HasSession() {
		userID = ExtractSessionUserID(r.Session(), m.sessionUserIDKey)
	}
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return next(r)
	}

	nowFn := m.now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn()
	check, err := m.store.CheckBan(r, userID, now)
	if err != nil {
		return web.Fail(err)
	}
	if check.Status == BanExpiredCleared && m.onExpired != nil {
		m.onExpired(r, userID, now)
	} else if check.Status == BanAllowed && m.onAllowed != nil {
		m.onAllowed(r, userID, now)
	}
	if check.IsAllowed() || check.Record == nil {
		return next(r)
	}
	return m.rejectedResponse(r, *check.Record)
}

func (m *EnforceUserBan) isExempt(requestPath string) bool {
	norm := normalizePath(requestPath)
	if m.redirectURL != "" {
		redirPath := extractRedirectPath(m.redirectURL)
		if redirPath != "" && pathMatches(norm, redirPath) {
			return true
		}
	}
	for _, exempt := range m.exemptPaths {
		if pathMatches(norm, exempt) {
			return true
		}
	}
	return false
}

func extractRedirectPath(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Path != "" {
		return u.Path
	}
	p, _, _ := strings.Cut(raw, "#")
	p, _, _ = strings.Cut(p, "?")
	return p
}

func (m *EnforceUserBan) rejectedResponse(r *web.Request, rec BanRecord) *web.Response {
	if r.WantsJSON() || r.ExpectsJSON() {
		var expUnix *int64
		if rec.BanExpiresAt != nil {
			ts := rec.BanExpiresAt.Unix()
			expUnix = &ts
		}
		return web.JSON(BannedResponse{
			Error:     "account_banned",
			Reason:    rec.BanReason,
			ExpiresAt: expUnix,
		}).WithStatus(http.StatusForbidden)
	}
	if m.redirectURL != "" {
		return web.Redirect(m.redirectURL)
	}
	msg := "Your account has been suspended."
	if rec.BanReason != "" {
		msg = "Your account has been suspended: " + rec.BanReason
	}
	return web.Text(msg).WithStatus(http.StatusForbidden)
}

func normalizePath(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" || trimmed == "/" {
		return "/"
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "/" {
		return "/"
	}
	return strings.TrimRight(cleaned, "/")
}

func pathMatches(normalizedReqPath, pattern string) bool {
	trimmed := strings.TrimSpace(pattern)
	if trimmed == "" {
		return false
	}
	if prefix, ok := strings.CutSuffix(trimmed, "/*"); ok {
		normPrefix := normalizePath(prefix)
		if normPrefix == "" || normPrefix == "/" {
			return strings.HasPrefix(normalizedReqPath, "/")
		}
		return normalizedReqPath == normPrefix || strings.HasPrefix(normalizedReqPath, normPrefix+"/")
	}
	return normalizedReqPath == normalizePath(trimmed)
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	c := *t
	return &c
}

func cloneUser(u User) User {
	u.BanExpiresAt = cloneTimePtr(u.BanExpiresAt)
	if u.Metadata != nil {
		u.Metadata = cloneMap(u.Metadata)
	}
	return u
}
