package admin

import (
	"context"
	"math"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"go.laravel.com/config"
)

// EnvRequirement describes an environment variable whose presence (never value) is audited.
type EnvRequirement struct {
	Key      string `json:"key"`
	Required bool   `json:"required"`
	Category string `json:"category"`
}

// EnvCheckItem is the redacted result of checking one environment variable.
// By design it never stores or serializes raw variable values.
type EnvCheckItem struct {
	Key      string `json:"key"`
	Present  bool   `json:"present"`
	Required bool   `json:"required"`
	Category string `json:"category"`
}

// CheckEnv evaluates requirements using lookup, reporting only whether each variable is non-empty.
func CheckEnv(requirements []EnvRequirement, lookup func(string) (string, bool)) []EnvCheckItem {
	items := make([]EnvCheckItem, 0, len(requirements))
	for _, req := range requirements {
		key := strings.TrimSpace(req.Key)
		present := false
		if key != "" && lookup != nil {
			if val, ok := lookup(key); ok && strings.TrimSpace(val) != "" {
				present = true
			}
		}
		items = append(items, EnvCheckItem{
			Key:      req.Key,
			Present:  present,
			Required: req.Required,
			Category: req.Category,
		})
	}
	return items
}

// CheckProcessEnv evaluates requirements against the current OS process environment (os.LookupEnv).
func CheckProcessEnv(requirements []EnvRequirement) []EnvCheckItem {
	return CheckEnv(requirements, os.LookupEnv)
}

// CheckLaravelEnv evaluates requirements against a *config.Env.
func CheckLaravelEnv(env *config.Env, requirements []EnvRequirement) []EnvCheckItem {
	if env == nil {
		return CheckProcessEnv(requirements)
	}
	return CheckEnv(requirements, env.Lookup)
}

// MemoryStats captures a snapshot of Go runtime memory metrics from runtime.ReadMemStats.
type MemoryStats struct {
	Alloc       uint64 `json:"alloc"`
	TotalAlloc  uint64 `json:"totalAlloc"`
	Sys         uint64 `json:"sys"`
	HeapAlloc   uint64 `json:"heapAlloc"`
	HeapInuse   uint64 `json:"heapInuse"`
	HeapObjects uint64 `json:"heapObjects"`
	NumGC       uint32 `json:"numGc"`
}

// DBPinger abstracts a database connectivity ping (satisfied directly by *sql.DB).
type DBPinger interface {
	PingContext(ctx context.Context) error
}

// DBPingFunc adapts a function into a DBPinger.
type DBPingFunc func(ctx context.Context) error

func (f DBPingFunc) PingContext(ctx context.Context) error { return f(ctx) }

// DBPingReport holds the outcome and measured latency of a database connectivity probe.
type DBPingReport struct {
	Checked   bool   `json:"checked"`
	OK        bool   `json:"ok"`
	LatencyMS int64  `json:"latencyMs"`
	Error     string `json:"error,omitempty"`
}

// RuntimeDiagnostics is a safe runtime/deploy diagnostic snapshot for admin dashboards.
// Never includes raw environment values or database credentials.
type RuntimeDiagnostics struct {
	AppVersion              string         `json:"appVersion"`
	AppEnv                  string         `json:"appEnv"`
	GoVersion               string         `json:"goVersion"`
	NumGoroutine            int            `json:"numGoroutine"`
	NumCPU                  int            `json:"numCpu"`
	Memory                  MemoryStats    `json:"memory"`
	UptimeSecs              int64          `json:"uptimeSecs"`
	DBChecked               bool           `json:"dbChecked"`
	DBOK                    bool           `json:"dbOk"`
	DBLatencyMS             int64          `json:"dbLatencyMs"`
	MissingRequiredEnvCount int            `json:"missingRequiredEnvCount"`
	EnvChecklist            []EnvCheckItem `json:"envChecklist"`
}

// IsHealthy reports whether all required env vars are present and (if configured) DB ping succeeded.
func (d RuntimeDiagnostics) IsHealthy() bool {
	if d.MissingRequiredEnvCount > 0 {
		return false
	}
	if d.DBChecked && !d.DBOK {
		return false
	}
	return true
}

// Diagnostics collects Go runtime stats, uptime, redacted env checks, and optional DB ping latency.
type Diagnostics struct {
	appVersion string
	appEnv     string
	startedAt  time.Time
	pinger     DBPinger
	envLookup  func(string) (string, bool)
}

// NewDiagnostics creates a Diagnostics collector anchored to the current time.
func NewDiagnostics(appVersion, appEnv string, pinger DBPinger) *Diagnostics {
	return NewDiagnosticsWithStart(appVersion, appEnv, time.Now(), pinger)
}

// NewDiagnosticsWithStart creates a Diagnostics collector with an explicit boot timestamp.
func NewDiagnosticsWithStart(appVersion, appEnv string, startedAt time.Time, pinger DBPinger) *Diagnostics {
	return &Diagnostics{
		appVersion: appVersion,
		appEnv:     appEnv,
		startedAt:  startedAt,
		pinger:     pinger,
		envLookup:  os.LookupEnv,
	}
}

// WithEnvLookup overrides the environment lookup function used by Collect.
func (d *Diagnostics) WithEnvLookup(lookup func(string) (string, bool)) *Diagnostics {
	copied := *d
	copied.envLookup = lookup
	return &copied
}

// Uptime returns elapsed time since the collector was created.
func (d *Diagnostics) Uptime() time.Duration {
	if d.startedAt.IsZero() {
		return 0
	}
	return time.Since(d.startedAt)
}

// PingDatabase probes the configured DBPinger and returns its status and latency in milliseconds.
func (d *Diagnostics) PingDatabase(ctx context.Context) DBPingReport {
	if d.pinger == nil {
		return DBPingReport{Checked: false, OK: true}
	}
	start := time.Now()
	err := d.pinger.PingContext(ctx)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return DBPingReport{
			Checked:   true,
			OK:        false,
			LatencyMS: latency,
			Error:     "database ping failed",
		}
	}
	return DBPingReport{
		Checked:   true,
		OK:        true,
		LatencyMS: latency,
	}
}

// Collect gathers a full RuntimeDiagnostics snapshot including Go runtime stats, memory metrics,
// uptime, redacted env checklist, and optional DB ping latency.
func (d *Diagnostics) Collect(ctx context.Context, requirements ...EnvRequirement) RuntimeDiagnostics {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	lookup := d.envLookup
	if lookup == nil {
		lookup = os.LookupEnv
	}
	checklist := CheckEnv(requirements, lookup)
	missing := 0
	for _, item := range checklist {
		if item.Required && !item.Present {
			missing++
		}
	}

	ping := d.PingDatabase(ctx)
	uptimeSecs := int64(d.Uptime() / time.Second)
	if uptimeSecs < 0 {
		uptimeSecs = 0
	}

	return RuntimeDiagnostics{
		AppVersion:   d.appVersion,
		AppEnv:       d.appEnv,
		GoVersion:    runtime.Version(),
		NumGoroutine: runtime.NumGoroutine(),
		NumCPU:       runtime.NumCPU(),
		Memory: MemoryStats{
			Alloc:       mem.Alloc,
			TotalAlloc:  mem.TotalAlloc,
			Sys:         mem.Sys,
			HeapAlloc:   mem.HeapAlloc,
			HeapInuse:   mem.HeapInuse,
			HeapObjects: mem.HeapObjects,
			NumGC:       mem.NumGC,
		},
		UptimeSecs:              uptimeSecs,
		DBChecked:               ping.Checked,
		DBOK:                    ping.OK,
		DBLatencyMS:             ping.LatencyMS,
		MissingRequiredEnvCount: missing,
		EnvChecklist:            checklist,
	}
}

// Ops overview aggregation (mirrors laravel-rust-admin/src/ops.rs) -------------------------------

// SubscriptionMetricRow is a subscription row for revenue & billing-sync aggregation.
type SubscriptionMetricRow struct {
	Category     string `json:"category,omitempty"`
	PaidAmount   *int64 `json:"paidAmount"`
	PaidCurrency string `json:"paidCurrency"`
	SyncedAt     *int64 `json:"syncedAt"`
	Active       bool   `json:"active"`
}

// FlaggedOrderItem represents a flagged order or top-up requiring manual admin review.
type FlaggedOrderItem struct {
	OrderID    string `json:"orderId"`
	ProductID  string `json:"productId"`
	UserID     string `json:"userId,omitempty"`
	Amount     int64  `json:"amount"`
	Currency   string `json:"currency"`
	FlagReason string `json:"flagReason,omitempty"`
	CreatedAt  int64  `json:"createdAt"`
}

// CurrencyRevenue aggregates verified revenue for a single uppercase ISO currency code.
type CurrencyRevenue struct {
	Currency   string           `json:"currency"`
	Total      int64            `json:"total"`
	ByCategory map[string]int64 `json:"byCategory,omitempty"`
}

// OpsOverview summarizes active subscriptions, verified revenue, unverified amounts,
// oldest billing sync lag, and flagged orders.
type OpsOverview struct {
	Subscriptions     int                `json:"subscriptions"`
	Revenue           []CurrencyRevenue  `json:"revenue"`
	UnverifiedAmounts int                `json:"unverifiedAmounts"`
	OldestSync        *int64             `json:"oldestSync,omitempty"`
	FlaggedOrders     []FlaggedOrderItem `json:"flaggedOrders"`
}

// iso4217Currencies is the active ISO 4217 currency code set used to validate revenue rows.
var iso4217Currencies = map[string]struct{}{
	"AED": {}, "AFN": {}, "ALL": {}, "AMD": {}, "ANG": {}, "AOA": {}, "ARS": {}, "AUD": {}, "AWG": {}, "AZN": {},
	"BAM": {}, "BBD": {}, "BDT": {}, "BGN": {}, "BHD": {}, "BIF": {}, "BMD": {}, "BND": {}, "BOB": {}, "BRL": {},
	"BSD": {}, "BTN": {}, "BWP": {}, "BYN": {}, "BZD": {}, "CAD": {}, "CDF": {}, "CHF": {}, "CLP": {}, "CNY": {},
	"COP": {}, "CRC": {}, "CUP": {}, "CVE": {}, "CZK": {}, "DJF": {}, "DKK": {}, "DOP": {}, "DZD": {}, "EGP": {},
	"ERN": {}, "ETB": {}, "EUR": {}, "FJD": {}, "FKP": {}, "GBP": {}, "GEL": {}, "GHS": {}, "GIP": {}, "GMD": {},
	"GNF": {}, "GTQ": {}, "GYD": {}, "HKD": {}, "HNL": {}, "HTG": {}, "HUF": {}, "IDR": {}, "ILS": {}, "INR": {},
	"IQD": {}, "IRR": {}, "ISK": {}, "JMD": {}, "JOD": {}, "JPY": {}, "KES": {}, "KGS": {}, "KHR": {}, "KMF": {},
	"KPW": {}, "KRW": {}, "KWD": {}, "KYD": {}, "KZT": {}, "LAK": {}, "LBP": {}, "LKR": {}, "LRD": {}, "LSL": {},
	"LYD": {}, "MAD": {}, "MDL": {}, "MGA": {}, "MKD": {}, "MMK": {}, "MNT": {}, "MOP": {}, "MRU": {}, "MUR": {},
	"MVR": {}, "MWK": {}, "MXN": {}, "MYR": {}, "MZN": {}, "NAD": {}, "NGN": {}, "NIO": {}, "NOK": {}, "NPR": {},
	"NZD": {}, "OMR": {}, "PAB": {}, "PEN": {}, "PGK": {}, "PHP": {}, "PKR": {}, "PLN": {}, "PYG": {}, "QAR": {},
	"RON": {}, "RSD": {}, "RUB": {}, "RWF": {}, "SAR": {}, "SBD": {}, "SCR": {}, "SDG": {}, "SEK": {}, "SGD": {},
	"SHP": {}, "SLE": {}, "SLL": {}, "SOS": {}, "SRD": {}, "SSP": {}, "STN": {}, "SVC": {}, "SYP": {}, "SZL": {},
	"THB": {}, "TJS": {}, "TMT": {}, "TND": {}, "TOP": {}, "TRY": {}, "TTD": {}, "TWD": {}, "TZS": {}, "UAH": {},
	"UGX": {}, "USD": {}, "UYU": {}, "UZS": {}, "VED": {}, "VES": {}, "VND": {}, "VUV": {}, "WST": {}, "XAF": {},
	"XCD": {}, "XCG": {}, "XDR": {}, "XOF": {}, "XPF": {}, "YER": {}, "ZAR": {}, "ZMW": {}, "ZWL": {},
}

func isValidISOCurrency(code string) bool {
	if len(code) != 3 {
		return false
	}
	_, ok := iso4217Currencies[code]
	return ok
}

// SummarizeOpsOverview performs pure deterministic aggregation over subscriptions and flagged orders.
func SummarizeOpsOverview(subscriptions []SubscriptionMetricRow, flaggedOrders []FlaggedOrderItem) OpsOverview {
	var (
		activeSubs int
		unverified int
		oldestSync *int64
	)
	revMap := make(map[string]*CurrencyRevenue)

	for _, row := range subscriptions {
		if !row.Active {
			continue
		}
		activeSubs++
		if row.SyncedAt != nil {
			ts := *row.SyncedAt
			if oldestSync == nil || ts < *oldestSync {
				v := ts
				oldestSync = &v
			}
		}

		curr := strings.ToUpper(strings.TrimSpace(row.PaidCurrency))
		if row.PaidAmount != nil && *row.PaidAmount >= 0 && isValidISOCurrency(curr) {
			amt := *row.PaidAmount
			entry, ok := revMap[curr]
			cat := strings.TrimSpace(row.Category)
			if ok {
				if amt > math.MaxInt64-entry.Total {
					unverified++
					continue
				}
				if cat != "" && entry.ByCategory != nil && amt > math.MaxInt64-entry.ByCategory[cat] {
					unverified++
					continue
				}
			} else {
				entry = &CurrencyRevenue{Currency: curr}
				revMap[curr] = entry
			}
			entry.Total += amt
			if cat != "" {
				if entry.ByCategory == nil {
					entry.ByCategory = make(map[string]int64)
				}
				entry.ByCategory[cat] += amt
			}
		} else {
			unverified++
		}
	}

	currencies := make([]string, 0, len(revMap))
	for c := range revMap {
		currencies = append(currencies, c)
	}
	sort.Strings(currencies)

	revenue := make([]CurrencyRevenue, 0, len(currencies))
	for _, c := range currencies {
		revenue = append(revenue, *revMap[c])
	}

	flagged := make([]FlaggedOrderItem, len(flaggedOrders))
	for i, item := range flaggedOrders {
		item.Currency = strings.ToUpper(strings.TrimSpace(item.Currency))
		flagged[i] = item
	}
	sort.Slice(flagged, func(i, j int) bool {
		if flagged[i].CreatedAt != flagged[j].CreatedAt {
			return flagged[i].CreatedAt > flagged[j].CreatedAt
		}
		return flagged[i].OrderID < flagged[j].OrderID
	})

	return OpsOverview{
		Subscriptions:     activeSubs,
		Revenue:           revenue,
		UnverifiedAmounts: unverified,
		OldestSync:        oldestSync,
		FlaggedOrders:     flagged,
	}
}

// SummarizeOpsOverviewLimited summarizes ops metrics and caps FlaggedOrders to maxFlagged newest items.
func SummarizeOpsOverviewLimited(subscriptions []SubscriptionMetricRow, flaggedOrders []FlaggedOrderItem, maxFlagged int) OpsOverview {
	ov := SummarizeOpsOverview(subscriptions, flaggedOrders)
	if maxFlagged >= 0 && len(ov.FlaggedOrders) > maxFlagged {
		limited := make([]FlaggedOrderItem, maxFlagged)
		copy(limited, ov.FlaggedOrders[:maxFlagged])
		ov.FlaggedOrders = limited
	}
	return ov
}
