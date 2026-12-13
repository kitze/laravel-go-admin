package admin_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/session"
	"go.laravel.com/web"

	"github.com/kitze/laravel-go-admin"
)

func TestImpersonationLifecycleSafetyGuardsAndBanner(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	sess := session.New("sess_initial_1", nil)
	beforeID := sess.ID()
	beforeToken := sess.Token()

	// 1. Self-impersonation rejected (422).
	if _, err := admin.StartImpersonation(sess, "admin_1", "admin_1", admin.WithNow(now)); !errors.Is(err, admin.ErrSelfImpersonation) {
		t.Fatalf("self impersonation err = %v, want ErrSelfImpersonation", err)
	}

	// 2. Impersonating peer or higher-role admin rejected (403).
	if _, err := admin.StartImpersonation(sess, "admin_1", "admin_2", admin.WithRoles("admin", "admin"), admin.WithNow(now)); !errors.Is(err, admin.ErrHigherRoleTarget) {
		t.Fatalf("peer admin impersonation err = %v, want ErrHigherRoleTarget", err)
	}
	if _, err := admin.StartImpersonation(sess, "admin_1", "super_1", admin.WithRoles("admin", "superadmin"), admin.WithNow(now)); !errors.Is(err, admin.ErrHigherRoleTarget) {
		t.Fatalf("higher admin impersonation err = %v, want ErrHigherRoleTarget", err)
	}

	// 3. Valid impersonation succeeds, regenerates session ID + CSRF token, sets banner state.
	rec, err := admin.StartImpersonation(sess, "admin_1", "user_42",
		admin.WithRoles("admin", "user"),
		admin.WithTTL(2*time.Hour),
		admin.WithNow(now),
	)
	if err != nil {
		t.Fatalf("StartImpersonation: %v", err)
	}
	if sess.ID() == beforeID || sess.Token() == beforeToken {
		t.Fatalf("expected session ID and CSRF token regeneration on impersonation start")
	}
	if rec.OriginalAdminID != "admin_1" || rec.TargetID != "user_42" || rec.ExpiresAt-rec.StartedAt != 7200 {
		t.Fatalf("unexpected record: %+v", rec)
	}

	// 4. Nested impersonation rejected (409).
	if _, err := admin.StartImpersonation(sess, "admin_1", "user_99", admin.WithNow(now)); !errors.Is(err, admin.ErrNestedImpersonation) {
		t.Fatalf("nested impersonation err = %v, want ErrNestedImpersonation", err)
	}

	// 5. Banner state reflects active impersonation in camelCase JSON.
	cfg := admin.DefaultConfig()
	cfg.Now = func() time.Time { return now }
	mgr, _ := admin.NewImpersonationManager(cfg)
	banner := mgr.Banner(sess)
	if !banner.Active || banner.OriginalAdminID != "admin_1" || banner.TargetID != "user_42" {
		t.Fatalf("unexpected banner: %+v", banner)
	}
	bannerJSON, _ := json.Marshal(banner)
	if !strings.Contains(string(bannerJSON), `"originalAdminId":"admin_1"`) {
		t.Fatalf("banner JSON = %s", bannerJSON)
	}

	// 6. Stop clears metadata, regenerates session, and returns original admin record.
	preStopID := sess.ID()
	stopped, err := mgr.StopImpersonation(sess, admin.WithNow(now))
	if err != nil || stopped == nil || stopped.OriginalAdminID != "admin_1" {
		t.Fatalf("StopImpersonation = (%+v, %v)", stopped, err)
	}
	if sess.ID() == preStopID {
		t.Fatalf("expected session ID regeneration on impersonation stop")
	}
	if mgr.Banner(sess).Active {
		t.Fatalf("expected inactive banner after stop")
	}

	// 7. Expired impersonation auto-clears and fails closed on stop (returns nil, does NOT restore admin).
	if _, err := mgr.StartImpersonation(sess, "admin_1", "user_exp", admin.WithTTL(2*time.Minute), admin.WithNow(now)); err != nil {
		t.Fatalf("StartImpersonation exp: %v", err)
	}
	later := now.Add(5 * time.Minute)
	stoppedExpired, err := mgr.StopImpersonation(sess, admin.WithNow(later))
	if err != nil || stoppedExpired != nil {
		t.Fatalf("StopImpersonation expired = (%+v, %v), want (nil, nil)", stoppedExpired, err)
	}
}

func TestUserSearchPaginationRolePlanBanAndAuditLog(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	users := admin.NewMemoryUserStore(
		admin.User{ID: "super_1", Email: "owner@example.com", Name: "Owner", Role: "superadmin", Plan: "enterprise", CreatedAt: now.Add(-3 * time.Hour)},
		admin.User{ID: "admin_1", Email: "admin@example.com", Name: "Alice Admin", Role: "admin", Plan: "pro", CreatedAt: now.Add(-2 * time.Hour)},
		admin.User{ID: "u_1", Email: "bob@example.com", Name: "Bob Builder", Role: "user", Plan: "free", CreatedAt: now.Add(-1 * time.Hour)},
		admin.User{ID: "u_2", Email: "carol@example.com", Name: "Carol Coder", Role: "user", Plan: "pro", CreatedAt: now},
	)

	cfg := admin.DefaultConfig()
	cfg.UserStore = users
	cfg.AuditMaxSnapshotBytes = 2048
	cfg.Now = func() time.Time { return now }

	svc, err := admin.NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Search + filter + pagination.
	page, err := svc.SearchUsers(ctx, admin.UserSearchQuery{Role: "user", Page: 1, PerPage: 1})
	if err != nil || page.Total != 2 || page.PageCount != 2 || len(page.Items) != 1 || !page.HasNext || page.Items[0].ID != "u_2" {
		t.Fatalf("SearchUsers role=user page 1 = (%+v, %v)", page, err)
	}
	qPage, err := svc.SearchUsers(ctx, admin.UserSearchQuery{Query: "bob"})
	if err != nil || qPage.Total != 1 || qPage.Items[0].ID != "u_1" {
		t.Fatalf("SearchUsers query=bob = (%+v, %v)", qPage, err)
	}

	// Role hierarchy enforcement: admin cannot promote self or modify superadmin or promote above admin.
	if _, err := svc.SetUserRole(ctx, "admin_1", "super_1", "user", "demote"); !errors.Is(err, admin.ErrHigherRoleTarget) {
		t.Fatalf("admin modifying superadmin err = %v, want ErrHigherRoleTarget", err)
	}
	if _, err := svc.SetUserRole(ctx, "admin_1", "u_1", "superadmin", "escalate"); !errors.Is(err, admin.ErrHigherRoleTarget) {
		t.Fatalf("admin escalating to superadmin err = %v, want ErrHigherRoleTarget", err)
	}

	// Valid role & plan updates record immutable audit entries.
	updatedRole, err := svc.SetUserRole(ctx, "admin_1", "u_1", "moderator", "Trusted helper")
	if err != nil || updatedRole.Role != "moderator" {
		t.Fatalf("SetUserRole = (%+v, %v)", updatedRole, err)
	}
	updatedPlan, err := svc.SetUserPlan(ctx, "admin_1", "u_1", "pro", "Comp upgrade")
	if err != nil || updatedPlan.Plan != "pro" {
		t.Fatalf("SetUserPlan = (%+v, %v)", updatedPlan, err)
	}

	// Ban + timed expiry check.
	if _, err := svc.BanUserFor(ctx, "admin_1", "u_2", "Spamming", time.Hour); err != nil {
		t.Fatalf("BanUserFor: %v", err)
	}
	chk, err := svc.CheckBan(ctx, "u_2")
	if err != nil || !chk.IsBanned() {
		t.Fatalf("CheckBan = (%+v, %v), want banned", chk, err)
	}

	// Audit log queries newest-first with actor/action/target filtering.
	allAudit, err := svc.QueryAudit(ctx, admin.AuditQuery{ActorID: "admin_1"})
	if err != nil || len(allAudit) != 3 {
		t.Fatalf("QueryAudit actor=admin_1 = (%d entries, %v)", len(allAudit), err)
	}
	if allAudit[0].Action != "user.ban" || allAudit[2].Action != "user.role.update" {
		t.Fatalf("unexpected audit order: %+v", allAudit)
	}
	byTarget, err := svc.QueryAudit(ctx, admin.AuditQuery{TargetType: "user", TargetID: "u_1", Action: "user.plan.update"})
	if err != nil || len(byTarget) != 1 || byTarget[0].Snapshot["newPlan"] != "pro" {
		t.Fatalf("QueryAudit filtered = (%+v, %v)", byTarget, err)
	}

	// Oversized audit snapshot rejected.
	if _, err := svc.RecordAudit(ctx, admin.NewAuditEntry{
		ActorID:    "admin_1",
		Action:     "huge.snap",
		TargetType: "user",
		TargetID:   "u_1",
		Snapshot:   map[string]any{"blob": strings.Repeat("x", 4096)},
	}); !errors.Is(err, admin.ErrInvalidInput) {
		t.Fatalf("oversized snapshot err = %v, want ErrInvalidInput", err)
	}
}

func TestBanMiddlewareLaravelRoutesDiagnosticsAndOpsOverview(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	dbPinged := false

	env := config.NewEnv(map[string]string{
		"APP_ENV":               "testing",
		"APP_KEY":               "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"ADMIN_SECRET_TEST_KEY": "super-secret-value-never-leak",
	})
	var banMW *admin.EnforceUserBan
	adminPkg := admin.New(func(cfg *admin.Config) {
		cfg.AppVersion = "1.2.3"
		cfg.Now = func() time.Time { return now }
		cfg.DBPinger = admin.DBPingFunc(func(context.Context) error {
			dbPinged = true
			return nil
		})
	})

	app, err := laravel.New(laravel.Options{
		Config:   config.FromEnv(env),
		Env:      env,
		Packages: []laravel.Package{adminPkg},
		Routes: laravel.Routes{
			API: func(route *routing.Router, _ *config.Config) {
				banMW = adminPkg.BanMiddleware().
					WithUserIDResolver(func(r *web.Request) (string, error) {
						return r.Header.Get("X-User-ID"), nil
					}).
					AddExemptPath("/api/support/*").
					AddExemptPath("/api/logout")

				route.Middleware(banMW).Group(func(r *routing.Router) {
					r.Get("/dashboard", func(req *web.Request) *web.Response {
						return web.JSON(map[string]any{"ok": true})
					})
					r.Post("/logout", func(req *web.Request) *web.Response {
						return web.Text("logged-out")
					})
					r.Get("/logout-evil", func(req *web.Request) *web.Response {
						return web.Text("should-block")
					})
					r.Get("/support/help", func(req *web.Request) *web.Response {
						return web.Text("support-ok")
					})
				})
				route.Get("/diagnostics", func(req *web.Request) *web.Response {
					svc := admin.From(req)
					diag := svc.CollectDiagnostics(req,
						admin.EnvRequirement{Key: "ADMIN_SECRET_TEST_KEY", Required: true, Category: "auth"},
						admin.EnvRequirement{Key: "MISSING_REQUIRED_ADMIN_VAR_9999", Required: true, Category: "billing"},
					)
					return web.JSON(diag)
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	ctx := app.Context(context.Background())
	svc := admin.From(ctx)

	// Ban user_perm permanently and user_expired in the past.
	if _, err := svc.BanUser(ctx, "admin_1", "user_perm", "Repeated spam", nil); err != nil {
		t.Fatalf("BanUser perm: %v", err)
	}
	past := now.Add(-time.Minute)
	if _, err := svc.BanUser(ctx, "admin_1", "user_expired", "Old ban", &past); err != nil {
		t.Fatalf("BanUser expired: %v", err)
	}

	// Permanent ban returns 403 JSON on /api/dashboard.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/dashboard", nil)
	req.Header.Set("X-User-ID", "user_perm")
	req.Header.Set("Accept", "application/json")
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"error":"account_banned"`) {
		t.Fatalf("banned /api/dashboard = (%d, %s)", rec.Code, rec.Body.String())
	}

	// Exempt paths (/api/logout, /api/support/*) succeed, while lookalike (/api/logout-evil) stays blocked!
	for _, tc := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodPost, "/api/logout", http.StatusOK},
		{http.MethodGet, "/api/support/help", http.StatusOK},
		{http.MethodGet, "/api/logout-evil", http.StatusForbidden},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.Header.Set("X-User-ID", "user_perm")
		app.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("%s %s status = %d, want %d", tc.method, tc.path, w.Code, tc.want)
		}
	}

	// Expired timed ban is auto-cleared and request passes!
	expRec := httptest.NewRecorder()
	expReq := httptest.NewRequest(http.MethodGet, "/api/dashboard", nil)
	expReq.Header.Set("X-User-ID", "user_expired")
	app.ServeHTTP(expRec, expReq)
	if expRec.Code != http.StatusOK {
		t.Fatalf("expired ban status = %d, want 200", expRec.Code)
	}
	if chk, _ := svc.CheckBan(ctx, "user_expired"); !chk.IsAllowed() {
		t.Fatalf("expected expired ban to be cleared, got %+v", chk)
	}

	// Diagnostics endpoint: verifies Go version, goroutines, MemStats, DB ping, and env redaction!
	diagRec := httptest.NewRecorder()
	app.ServeHTTP(diagRec, httptest.NewRequest(http.MethodGet, "/api/diagnostics", nil))
	if diagRec.Code != http.StatusOK {
		t.Fatalf("GET /api/diagnostics status = %d, body = %s", diagRec.Code, diagRec.Body.String())
	}
	if strings.Contains(diagRec.Body.String(), "super-secret-value-never-leak") {
		t.Fatalf("diagnostics leaked raw env value!")
	}
	if pathVal := os.Getenv("PATH"); pathVal != "" && strings.Contains(diagRec.Body.String(), pathVal) {
		t.Fatalf("diagnostics leaked PATH value")
	}
	var diag admin.RuntimeDiagnostics
	if err := json.Unmarshal(diagRec.Body.Bytes(), &diag); err != nil {
		t.Fatalf("unmarshal diagnostics: %v", err)
	}
	if !dbPinged || !diag.DBChecked || !diag.DBOK || diag.GoVersion == "" || diag.NumGoroutine <= 0 || diag.Memory.Sys == 0 || diag.MissingRequiredEnvCount != 1 || diag.IsHealthy() {
		t.Fatalf("unexpected diagnostics: %+v", diag)
	}

	// Config validation rejects open redirect URLs & redacts query strings in String().
	badCfg := admin.DefaultConfig()
	badCfg.BanRedirectURL = "https://evil.example/phish"
	if err := badCfg.Validate(); err == nil {
		t.Fatalf("expected open redirect validation failure")
	}
	goodCfg := admin.DefaultConfig()
	goodCfg.BanRedirectURL = "/banned?token=secret123"
	if err := goodCfg.Validate(); err != nil {
		t.Fatalf("goodCfg.Validate: %v", err)
	}
	if strings.Contains(fmt.Sprint(goodCfg), "secret123") {
		t.Fatalf("Config.String leaked redirect query param: %s", fmt.Sprint(goodCfg))
	}

	// Ops overview pure aggregation.
	amt1, amt2 := int64(2900), int64(4900)
	t1, t2 := int64(1000), int64(500)
	ov := admin.SummarizeOpsOverviewLimited(
		[]admin.SubscriptionMetricRow{
			{Category: "pro", PaidAmount: &amt1, PaidCurrency: "usd", SyncedAt: &t1, Active: true},
			{Category: "api", PaidAmount: &amt2, PaidCurrency: "USD", SyncedAt: &t2, Active: true},
			{PaidAmount: nil, PaidCurrency: "USD", Active: true},
			{PaidAmount: &amt1, PaidCurrency: "EUR", Active: false},
		},
		[]admin.FlaggedOrderItem{
			{OrderID: "ord_old", Currency: "usd", CreatedAt: 100},
			{OrderID: "ord_new", Currency: "eur", CreatedAt: 200},
		},
		1,
	)
	if ov.Subscriptions != 3 || ov.UnverifiedAmounts != 1 || ov.OldestSync == nil || *ov.OldestSync != 500 ||
		len(ov.Revenue) != 1 || ov.Revenue[0].Total != 7800 || len(ov.FlaggedOrders) != 1 || ov.FlaggedOrders[0].OrderID != "ord_new" {
		t.Fatalf("unexpected OpsOverview: %+v", ov)
	}
}

var errActorLookupUnavailable = errors.New("db unavailable")

type failingActorUserStore struct {
	admin.UserStore
	failActorID string
	actorCalls  atomic.Int32
}

func (f *failingActorUserStore) FindUser(ctx context.Context, userID string) (admin.User, bool, error) {
	if userID == f.failActorID {
		f.actorCalls.Add(1)
		return admin.User{}, false, errActorLookupUnavailable
	}
	return f.UserStore.FindUser(ctx, userID)
}

func TestSecurityAuditRegressions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	// 1. Impersonation WithRoles fails closed on unknown or empty roles.
	sess := session.New("sess_audit_1", nil)
	for _, tc := range [][2]string{
		{"", "owner"},
		{"staff", "superadmin"},
		{"admin", "unknown_super"},
	} {
		if _, err := admin.StartImpersonation(sess, "a1", "u1", admin.WithRoles(tc[0], tc[1]), admin.WithNow(now)); !errors.Is(err, admin.ErrHigherRoleTarget) {
			t.Fatalf("WithRoles(%q, %q) err = %v, want ErrHigherRoleTarget", tc[0], tc[1], err)
		}
	}

	// 2. Expired impersonation clears target SessionUserIDKey (fail closed) on Banner/ActiveImpersonation.
	cfgImp := admin.DefaultConfig()
	curTime := now
	cfgImp.Now = func() time.Time { return curTime }
	mgr, err := admin.NewImpersonationManager(cfgImp)
	if err != nil {
		t.Fatalf("NewImpersonationManager: %v", err)
	}
	if _, err := mgr.StartImpersonation(sess, "admin_1", "target_u1", admin.WithRoles("admin", "user"), admin.WithTTL(2*time.Minute)); err != nil {
		t.Fatalf("StartImpersonation: %v", err)
	}
	sess.Put(admin.DefaultSessionUserIDKey, "target_u1")
	beforeExpiredID := sess.ID()
	curTime = now.Add(5 * time.Minute)
	if banner := mgr.Banner(sess); banner.Active {
		t.Fatalf("expected inactive banner after expiry")
	}
	if gotUID := admin.ExtractSessionUserID(sess, admin.DefaultSessionUserIDKey); gotUID != "" {
		t.Fatalf("expired impersonation left session logged in as %q", gotUID)
	}
	if sess.ID() == beforeExpiredID {
		t.Fatalf("expected session regeneration when clearing expired impersonation")
	}

	// 3. SetUserRole fails closed on actor lookup error, unknown roles, and invalid audit reason.
	baseUsers := admin.NewMemoryUserStore(
		admin.User{ID: "owner_1", Role: "owner", Plan: "enterprise", CreatedAt: now},
		admin.User{ID: "admin_1", Role: "admin", Plan: "pro", CreatedAt: now},
		admin.User{ID: "u_1", Role: "user", Plan: "free", CreatedAt: now},
	)
	errUsers := &failingActorUserStore{UserStore: baseUsers, failActorID: "admin_1"}
	errCfg := admin.DefaultConfig()
	errCfg.UserStore = errUsers
	errCfg.Now = func() time.Time { return now }
	errSvc, _ := admin.NewService(errCfg)
	if _, err := errSvc.SetUserRole(ctx, "admin_1", "owner_1", "user", "attack"); !errors.Is(err, errActorLookupUnavailable) {
		t.Fatalf("SetUserRole err = %v, want errActorLookupUnavailable", err)
	}
	if errUsers.actorCalls.Load() == 0 {
		t.Fatalf("expected overridden FindUser to be invoked for non-atomic UserStore")
	}
	if got, _, _ := baseUsers.FindUser(ctx, "owner_1"); got.Role != "owner" {
		t.Fatalf("owner_1 role mutated on lookup error: %+v", got)
	}

	// Standard service checks: unknown role, oversized reason rejected before mutation, ban hierarchy/self-ban.
	curSvcTime := now
	svcCfg := admin.DefaultConfig()
	svcCfg.UserStore = baseUsers
	svcCfg.Now = func() time.Time { return curSvcTime }
	svc, _ := admin.NewService(svcCfg)

	if _, err := svc.SetUserRole(ctx, "admin_1", "u_1", "custom_unranked", "ok"); !errors.Is(err, admin.ErrHigherRoleTarget) {
		t.Fatalf("unknown newRole err = %v, want ErrHigherRoleTarget", err)
	}
	if _, err := svc.SetUserRole(ctx, "admin_1", "u_1", "moderator", strings.Repeat("x", 1001)); !errors.Is(err, admin.ErrInvalidInput) {
		t.Fatalf("oversized reason err = %v, want ErrInvalidInput", err)
	}
	if got, _, _ := baseUsers.FindUser(ctx, "u_1"); got.Role != "user" {
		t.Fatalf("u_1 role mutated despite oversized reason: %+v", got)
	}
	if _, err := svc.BanUser(ctx, "admin_1", "owner_1", "coup", nil); !errors.Is(err, admin.ErrHigherRoleTarget) {
		t.Fatalf("admin banning owner err = %v, want ErrHigherRoleTarget", err)
	}
	if _, err := svc.BanUser(ctx, "admin_1", "admin_1", "self", nil); !errors.Is(err, admin.ErrForbidden) {
		t.Fatalf("self-ban err = %v, want ErrForbidden", err)
	}

	// 4. Timed ban expiry reconciles UserStore ban projection.
	if _, err := svc.BanUserFor(ctx, "admin_1", "u_1", "temp", time.Minute); err != nil {
		t.Fatalf("BanUserFor: %v", err)
	}
	if u, _, _ := baseUsers.FindUser(ctx, "u_1"); !u.Banned {
		t.Fatalf("expected u_1 banned in UserStore")
	}
	curSvcTime = now.Add(2 * time.Minute)
	chk, err := svc.CheckBan(ctx, "u_1")
	if err != nil || chk.Status != admin.BanExpiredCleared {
		t.Fatalf("CheckBan after expiry = (%+v, %v)", chk, err)
	}
	if u, _, _ := baseUsers.FindUser(ctx, "u_1"); u.Banned {
		t.Fatalf("expected expired ban to clear UserStore projection too")
	}

	// 5. Config() clones RoleRanks and BanExemptPaths (no live aliasing).
	cfgCopy := svc.Config()
	cfgCopy.RoleRanks["user"] = 999
	cfgCopy.BanExemptPaths[0] = "/hacked"
	if svc.Config().RoleRanks["user"] != 0 || svc.Config().BanExemptPaths[0] != "/logout" {
		t.Fatalf("Config() leaked live mutable map/slice")
	}

	// 6. Empty Metadata map isolation & exact int64 (> 2^53) preservation in Metadata & Audit snapshots.
	const bigInt64 int64 = 9007199254740993
	emptyMeta := map[string]any{}
	baseUsers.PutUser(admin.User{ID: "u_meta", Role: "user", Metadata: emptyMeta})
	emptyMeta["mutated"] = true
	gotMetaUser, _, _ := baseUsers.FindUser(ctx, "u_meta")
	if _, leaked := gotMetaUser.Metadata["mutated"]; leaked {
		t.Fatalf("PutUser aliased caller's empty Metadata map")
	}
	baseUsers.PutUser(admin.User{ID: "u_big", Role: "user", Metadata: map[string]any{"ext": bigInt64}})
	gotBigUser, _, _ := baseUsers.FindUser(ctx, "u_big")
	if v, ok := gotBigUser.Metadata["ext"].(int64); !ok || v != bigInt64 {
		t.Fatalf("User.Metadata corrupted big int64: got %T %v", gotBigUser.Metadata["ext"], gotBigUser.Metadata["ext"])
	}
	recEntry, err := svc.RecordAudit(ctx, admin.NewAuditEntry{
		ActorID:    "admin_1",
		Action:     "test.bigint",
		TargetType: "user",
		TargetID:   "u_big",
		Snapshot:   map[string]any{"externalId": bigInt64},
	})
	if err != nil {
		t.Fatalf("RecordAudit: %v", err)
	}
	if v, ok := recEntry.Snapshot["externalId"].(int64); !ok || v != bigInt64 {
		t.Fatalf("Audit snapshot corrupted big int64: got %T %v", recEntry.Snapshot["externalId"], recEntry.Snapshot["externalId"])
	}

	// 7. MemoryAuditStore.Query handles negative and overflowing limits safely.
	memAudit := admin.NewMemoryAuditStore()
	_, _ = memAudit.Append(ctx, admin.AuditEntry{ActorID: "a", Action: "x", TargetType: "u", TargetID: "1", CreatedAt: now})
	_, _ = memAudit.Append(ctx, admin.AuditEntry{ActorID: "a", Action: "x", TargetType: "u", TargetID: "2", CreatedAt: now.Add(time.Second)})
	if res, err := memAudit.Query(ctx, admin.AuditQuery{}, -1); err != nil || len(res) != 0 {
		t.Fatalf("negative limit query = (%v, %v), want empty", res, err)
	}
	if res, err := memAudit.Query(ctx, admin.AuditQuery{Offset: 1}, math.MaxInt); err != nil || len(res) != 1 {
		t.Fatalf("overflow limit query = (%d, %v), want 1", len(res), err)
	}

	// 8. UserSearchQuery.Offset() saturates on overflow.
	hugeQ := admin.UserSearchQuery{Page: math.MaxInt, PerPage: 2}.Normalize(25, 200)
	if off := hugeQ.Offset(); off != math.MaxInt {
		t.Fatalf("Offset() overflow = %d, want MaxInt", off)
	}

	// 9. SummarizeOpsOverview prevents int64 overflow wrap.
	maxAmt, oneAmt := int64(math.MaxInt64), int64(1)
	ov := admin.SummarizeOpsOverview([]admin.SubscriptionMetricRow{
		{Category: "pro", PaidAmount: &maxAmt, PaidCurrency: "USD", Active: true},
		{Category: "pro", PaidAmount: &oneAmt, PaidCurrency: "USD", Active: true},
	}, nil)
	if len(ov.Revenue) != 1 || ov.Revenue[0].Total != math.MaxInt64 || ov.UnverifiedAmounts != 1 {
		t.Fatalf("SummarizeOpsOverview overflow handling failed: %+v", ov)
	}

	// 10. BanRedirectURL with #fragment doesn't loop, and path traversal doesn't bypass exempt prefix.
	banStore := admin.NewMemoryBanStore()
	_ = banStore.SetBan(ctx, admin.BanRecord{UserID: "u_ban", Banned: true, BanReason: "spam"}, now)
	mwCfg := admin.DefaultConfig()
	mwCfg.BanRedirectURL = "/banned#details"
	mwCfg.BanExemptPaths = []string{"/support/*"}
	mwCfg.Now = func() time.Time { return now }
	mw := admin.NewEnforceUserBan(banStore, mwCfg).WithUserIDResolver(func(*web.Request) (string, error) {
		return "u_ban", nil
	})
	allowed := false
	mw.Handle(web.NewRequest(httptest.NewRequest(http.MethodGet, "/banned", nil)), func(*web.Request) *web.Response {
		allowed = true
		return web.Text("ok")
	})
	if !allowed {
		t.Fatalf("/banned should be exempt for BanRedirectURL='/banned#details'")
	}
	traversalPassed := false
	resp := mw.Handle(web.NewRequest(httptest.NewRequest(http.MethodGet, "/support/../dashboard", nil)), func(*web.Request) *web.Response {
		traversalPassed = true
		return web.Text("ok")
	})
	if traversalPassed || resp.Status == http.StatusOK {
		t.Fatalf("path traversal /support/../dashboard bypassed ban middleware!")
	}
}

type flakyBanProjectionUserStore struct {
	admin.UserStore
	failClearOnce atomic.Bool
}

func (s *flakyBanProjectionUserStore) UpdateUserBan(ctx context.Context, record admin.BanRecord, now time.Time) (admin.User, error) {
	if !record.Banned && s.failClearOnce.CompareAndSwap(true, false) {
		return admin.User{}, errors.New("transient user store error")
	}
	return s.UserStore.UpdateUserBan(ctx, record, now)
}

type panicOnceBanStore struct {
	*admin.MemoryBanStore
	panicOnce atomic.Bool
}

func (p *panicOnceBanStore) SetBan(ctx context.Context, record admin.BanRecord, now time.Time) error {
	if p.panicOnce.CompareAndSwap(true, false) {
		panic("ban store panic")
	}
	return p.MemoryBanStore.SetBan(ctx, record, now)
}

func TestDeepCloneTypedContainersMutexPanicSafetyAndSearchExpiry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	type nestedNote struct {
		Tag string
	}

	// 1. Deep clone isolates typed maps, typed slices, slices of maps, and struct pointers.
	tags := map[string]string{"env": "prod"}
	nums := []int{1, 2, 3}
	note := &nestedNote{Tag: "initial"}
	nested := []map[string]any{{"k": "v1"}}

	users := admin.NewMemoryUserStore(admin.User{
		ID:        "u_clone",
		Role:      "user",
		Plan:      "free",
		CreatedAt: now,
		Metadata: map[string]any{
			"tags":   tags,
			"nums":   nums,
			"note":   note,
			"nested": nested,
		},
	})
	tags["env"] = "mutated"
	nums[0] = 999
	note.Tag = "mutated"
	nested[0]["k"] = "mutated"

	got, ok, err := users.FindUser(ctx, "u_clone")
	if err != nil || !ok {
		t.Fatalf("FindUser: (%v, %v)", ok, err)
	}
	if got.Metadata["tags"].(map[string]string)["env"] != "prod" ||
		got.Metadata["nums"].([]int)[0] != 1 ||
		got.Metadata["note"].(*nestedNote).Tag != "initial" ||
		got.Metadata["nested"].([]map[string]any)[0]["k"] != "v1" {
		t.Fatalf("deep clone retained caller references: %#v", got.Metadata)
	}
	// Mutating returned object also must not affect store.
	got.Metadata["tags"].(map[string]string)["env"] = "caller-mutated"
	got2, _, _ := users.FindUser(ctx, "u_clone")
	if got2.Metadata["tags"].(map[string]string)["env"] != "prod" {
		t.Fatalf("mutating returned User.Metadata leaked into store")
	}

	// 2. Store panic in BanUser releases banMu so subsequent operations do not deadlock.
	panicBans := &panicOnceBanStore{MemoryBanStore: admin.NewMemoryBanStore()}
	panicBans.panicOnce.Store(true)
	curNow := now
	cfg := admin.DefaultConfig()
	cfg.UserStore = users
	cfg.BanStore = panicBans
	cfg.Now = func() time.Time { return curNow }
	svc, err := admin.NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		_, _ = svc.BanUser(ctx, "admin_1", "u_clone", "test", nil)
	}()
	if !panicked {
		t.Fatal("expected panic from panicOnceBanStore")
	}
	done := make(chan error, 1)
	go func() {
		_, err := svc.BanUserFor(ctx, "admin_1", "u_clone", "temp", time.Minute)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("BanUserFor after recovered panic: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("banMu remained deadlocked after store panic")
	}

	// 3. SearchUsers reflects expired timed bans using Config.Now without calling CheckBan first.
	curNow = now.Add(2 * time.Minute)
	wantBanned := true
	bannedPage, err := svc.SearchUsers(ctx, admin.UserSearchQuery{Banned: &wantBanned})
	if err != nil || bannedPage.Total != 0 {
		t.Fatalf("SearchUsers(Banned=true) after expiry = (%+v, %v), want Total=0", bannedPage, err)
	}
	wantNotBanned := false
	unbannedPage, err := svc.SearchUsers(ctx, admin.UserSearchQuery{Banned: &wantNotBanned})
	if err != nil || unbannedPage.Total != 1 || unbannedPage.Items[0].Banned {
		t.Fatalf("SearchUsers(Banned=false) after expiry = (%+v, %v), want 1 unbanned item", unbannedPage, err)
	}

	// 4. Context cancellation in SearchUsers and MemoryAuditStore.Query.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := svc.SearchUsers(canceledCtx, admin.UserSearchQuery{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("SearchUsers canceled err = %v, want context.Canceled", err)
	}
	if _, err := svc.QueryAudit(canceledCtx, admin.AuditQuery{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("QueryAudit canceled err = %v, want context.Canceled", err)
	}

	// 5. Retryable expiry reconciliation recovers after transient UserStore failure.
	flakyBase := admin.NewMemoryUserStore(admin.User{ID: "u_flaky", Role: "user", CreatedAt: now})
	flakyUsers := &flakyBanProjectionUserStore{UserStore: flakyBase}
	flakyNow := now
	flakyCfg := admin.DefaultConfig()
	flakyCfg.UserStore = flakyUsers
	flakyCfg.Now = func() time.Time { return flakyNow }
	flakySvc, err := admin.NewService(flakyCfg)
	if err != nil {
		t.Fatalf("flaky NewService: %v", err)
	}
	if _, err := flakySvc.BanUserFor(ctx, "admin_1", "u_flaky", "temp", time.Minute); err != nil {
		t.Fatalf("BanUserFor: %v", err)
	}
	flakyUsers.failClearOnce.Store(true)
	flakyNow = now.Add(2 * time.Minute)
	if _, err := flakySvc.CheckBan(ctx, "u_flaky"); err == nil {
		t.Fatal("expected first CheckBan projection update to fail")
	}
	// Second CheckBan retries pending reconciliation and converges User.Banned -> false.
	if chk, err := flakySvc.CheckBan(ctx, "u_flaky"); err != nil || !chk.IsAllowed() {
		t.Fatalf("second CheckBan = (%+v, %v)", chk, err)
	}
	if u, _, _ := flakyBase.FindUser(ctx, "u_flaky"); u.Banned {
		t.Fatalf("expected u_flaky User.Banned to converge to false after retry")
	}

	// 6. Concurrent SetUserPlan produces a consistent audit transition chain.
	planUsers := admin.NewMemoryUserStore(
		admin.User{ID: "admin_1", Role: "admin", Plan: "pro", CreatedAt: now},
		admin.User{ID: "u_plan", Role: "user", Plan: "free", CreatedAt: now},
	)
	planCfg := admin.DefaultConfig()
	planCfg.UserStore = planUsers
	planCfg.Now = func() time.Time { return now }
	planSvc, _ := admin.NewService(planCfg)
	var wg sync.WaitGroup
	for _, plan := range []string{"starter", "pro"} {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			if _, err := planSvc.SetUserPlan(ctx, "admin_1", "u_plan", p, "upgrade"); err != nil {
				t.Errorf("SetUserPlan(%s): %v", p, err)
			}
		}(plan)
	}
	wg.Wait()
	entries, err := planSvc.QueryAudit(ctx, admin.AuditQuery{TargetID: "u_plan", Action: "user.plan.update"})
	if err != nil || len(entries) != 2 {
		t.Fatalf("plan audit entries = (%d, %v)", len(entries), err)
	}
	prevs := map[string]int{}
	for _, e := range entries {
		prevs[fmt.Sprint(e.Snapshot["previousPlan"])]++
	}
	if prevs["free"] != 1 {
		t.Fatalf("expected exactly one transition from 'free', got %+v", prevs)
	}

	// 7. OpsOverview rejects malformed currency codes and caps limited FlaggedOrders backing capacity.
	amt := int64(500)
	var manyFlagged []admin.FlaggedOrderItem
	for i := range 200 {
		manyFlagged = append(manyFlagged, admin.FlaggedOrderItem{
			OrderID: fmt.Sprintf("ord_%03d", i), Currency: "USD", CreatedAt: int64(i),
		})
	}
	ov := admin.SummarizeOpsOverviewLimited([]admin.SubscriptionMetricRow{
		{PaidAmount: &amt, PaidCurrency: " usd ", Active: true},
		{PaidAmount: &amt, PaidCurrency: "US", Active: true},
		{PaidAmount: &amt, PaidCurrency: "123", Active: true},
		{PaidAmount: &amt, PaidCurrency: "ZZZ", Active: true},
		{PaidAmount: &amt, PaidCurrency: "UNKNOWN", Active: true},
	}, manyFlagged, 1)
	if len(ov.Revenue) != 1 || ov.Revenue[0].Currency != "USD" || ov.Revenue[0].Total != 500 || ov.UnverifiedAmounts != 4 {
		t.Fatalf("currency validation failed: %+v", ov)
	}
	if len(ov.FlaggedOrders) != 1 || cap(ov.FlaggedOrders) != 1 || ov.FlaggedOrders[0].OrderID != "ord_199" {
		t.Fatalf("limited flagged orders retained excess capacity or wrong item: len=%d cap=%d items=%+v", len(ov.FlaggedOrders), cap(ov.FlaggedOrders), ov.FlaggedOrders)
	}

	// 8. MemoryBanStore deletes entries on clear and expiry.
	bs := admin.NewMemoryBanStore()
	_ = bs.SetBan(ctx, admin.BanRecord{UserID: "u_del", Banned: true}, now)
	_ = bs.ClearBan(ctx, "u_del", now)
	if _, exists, _ := bs.GetBan(ctx, "u_del"); exists {
		t.Fatal("expected ClearBan to delete record from MemoryBanStore")
	}
}
