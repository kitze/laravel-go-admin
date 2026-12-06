package admin_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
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
