package admin

import (
	"context"
	"encoding/json"
	"reflect"
	"sort"
	"sync"
	"time"
)

// AuditEntry is an immutable admin audit log record.
type AuditEntry struct {
	ID         int64          `json:"id"`
	ActorID    string         `json:"actorId"`
	Action     string         `json:"action"`
	TargetType string         `json:"targetType"`
	TargetID   string         `json:"targetId"`
	Reason     string         `json:"reason,omitempty"`
	Snapshot   map[string]any `json:"snapshot"`
	CreatedAt  time.Time      `json:"createdAt"`
}

// NewAuditEntry is the input payload for appending a new immutable audit log entry.
type NewAuditEntry struct {
	ActorID    string
	Action     string
	TargetType string
	TargetID   string
	Reason     string
	Snapshot   map[string]any
}

// AuditQuery specifies filter and pagination criteria for querying audit log entries.
type AuditQuery struct {
	ActorID    string
	Action     string
	TargetType string
	TargetID   string
	Limit      int
	HasLimit   bool
	Offset     int
}

// AuditStore is a strictly append-only persistence interface for admin audit entries.
// By design, AuditStore exposes no update or delete methods.
type AuditStore interface {
	Append(ctx context.Context, entry AuditEntry) (AuditEntry, error)
	Query(ctx context.Context, query AuditQuery, limit int) ([]AuditEntry, error)
	Find(ctx context.Context, id int64) (AuditEntry, bool, error)
}

// MemoryAuditStore is a strictly append-only, race-free in-memory AuditStore.
type MemoryAuditStore struct {
	mu      sync.RWMutex
	seq     int64
	entries []AuditEntry
}

// NewMemoryAuditStore creates an empty MemoryAuditStore.
func NewMemoryAuditStore() *MemoryAuditStore {
	return &MemoryAuditStore{}
}

func (m *MemoryAuditStore) Append(_ context.Context, entry AuditEntry) (AuditEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	entry.ID = m.seq
	entry.Snapshot = cloneMap(entry.Snapshot)
	m.entries = append(m.entries, entry)
	out := entry
	out.Snapshot = cloneMap(entry.Snapshot)
	return out, nil
}

func (m *MemoryAuditStore) Query(ctx context.Context, q AuditQuery, limit int) ([]AuditEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		return []AuditEntry{}, nil
	}

	m.mu.RLock()
	var matched []AuditEntry
	for idx, e := range m.entries {
		if idx&255 == 255 {
			if err := ctx.Err(); err != nil {
				m.mu.RUnlock()
				return nil, err
			}
		}
		if q.ActorID != "" && e.ActorID != q.ActorID {
			continue
		}
		if q.Action != "" && e.Action != q.Action {
			continue
		}
		if q.TargetType != "" && e.TargetType != q.TargetType {
			continue
		}
		if q.TargetID != "" && e.TargetID != q.TargetID {
			continue
		}
		matched = append(matched, e)
	}
	m.mu.RUnlock()

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Order newest-first: CreatedAt DESC, ID DESC (matching laravel-rust-admin).
	sort.Slice(matched, func(i, j int) bool {
		if !matched[i].CreatedAt.Equal(matched[j].CreatedAt) {
			return matched[i].CreatedAt.After(matched[j].CreatedAt)
		}
		return matched[i].ID > matched[j].ID
	})

	offset := q.Offset
	if offset < 0 {
		offset = 0
	}
	if offset >= len(matched) {
		return []AuditEntry{}, nil
	}
	remaining := len(matched) - offset
	count := limit
	if count > remaining {
		count = remaining
	}
	page := make([]AuditEntry, count)
	for i := 0; i < count; i++ {
		copied := matched[offset+i]
		copied.Snapshot = cloneMap(copied.Snapshot)
		page[i] = copied
	}
	return page, nil
}

func (m *MemoryAuditStore) Find(_ context.Context, id int64) (AuditEntry, bool, error) {
	if id <= 0 {
		return AuditEntry{}, false, nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, e := range m.entries {
		if e.ID == id {
			copied := e
			copied.Snapshot = cloneMap(e.Snapshot)
			return copied, true, nil
		}
	}
	return AuditEntry{}, false, nil
}

// AuditLog is a strictly append-only service for recording and querying admin audit entries.
type AuditLog struct {
	cfg   Config
	store AuditStore
}

// NewAuditLog creates an AuditLog backed by store (defaults to MemoryAuditStore when nil).
func NewAuditLog(cfg Config, store AuditStore) (*AuditLog, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if store == nil {
		store = NewMemoryAuditStore()
	}
	return &AuditLog{cfg: cloneConfig(cfg), store: store}, nil
}

// Record validates and appends an immutable audit log entry.
func (a *AuditLog) Record(ctx context.Context, input NewAuditEntry) (AuditEntry, error) {
	if err := a.cfg.Validate(); err != nil {
		return AuditEntry{}, err
	}
	if err := validateStrictID("actor_id", input.ActorID, maxIDLen); err != nil {
		return AuditEntry{}, err
	}
	if err := validateStrictID("action", input.Action, maxIDLen); err != nil {
		return AuditEntry{}, err
	}
	if err := validateStrictID("target_type", input.TargetType, maxTargetTypeLen); err != nil {
		return AuditEntry{}, err
	}
	if err := validateStrictID("target_id", input.TargetID, maxIDLen); err != nil {
		return AuditEntry{}, err
	}
	reason, err := validateOptionalReason("reason", input.Reason)
	if err != nil {
		return AuditEntry{}, err
	}

	snap := input.Snapshot
	if snap == nil {
		snap = map[string]any{}
	}
	snapBytes, err := json.Marshal(snap)
	if err != nil {
		return AuditEntry{}, invalidInput("invalid snapshot JSON: %v", err)
	}
	if len(snapBytes) > a.cfg.AuditMaxSnapshotBytes {
		return AuditEntry{}, invalidInput("snapshot exceeds maximum size of %d bytes", a.cfg.AuditMaxSnapshotBytes)
	}

	nowFn := a.cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return a.store.Append(ctx, AuditEntry{
		ActorID:    input.ActorID,
		Action:     input.Action,
		TargetType: input.TargetType,
		TargetID:   input.TargetID,
		Reason:     reason,
		Snapshot:   snap,
		CreatedAt:  nowFn(),
	})
}

// Query lists immutable audit entries matching q, ordered newest-first.
func (a *AuditLog) Query(ctx context.Context, q AuditQuery) ([]AuditEntry, error) {
	if err := a.cfg.Validate(); err != nil {
		return nil, err
	}
	if (q.HasLimit && q.Limit <= 0) || q.Limit < 0 {
		return nil, invalidInput("limit must be >= 1")
	}
	if q.Offset < 0 {
		return nil, invalidInput("offset must be >= 0")
	}
	if q.ActorID != "" {
		if err := validateStrictID("actor_id", q.ActorID, maxIDLen); err != nil {
			return nil, err
		}
	}
	if q.Action != "" {
		if err := validateStrictID("action", q.Action, maxIDLen); err != nil {
			return nil, err
		}
	}
	if q.TargetType != "" {
		if err := validateStrictID("target_type", q.TargetType, maxTargetTypeLen); err != nil {
			return nil, err
		}
	}
	if q.TargetID != "" {
		if err := validateStrictID("target_id", q.TargetID, maxIDLen); err != nil {
			return nil, err
		}
	}

	limit := q.Limit
	if limit == 0 {
		limit = a.cfg.AuditDefaultPageSize
	}
	if limit > a.cfg.AuditMaxPageSize {
		limit = a.cfg.AuditMaxPageSize
	}
	return a.store.Query(ctx, q, limit)
}

// Find returns a single immutable audit entry by ID.
func (a *AuditLog) Find(ctx context.Context, id int64) (AuditEntry, bool, error) {
	if id <= 0 {
		return AuditEntry{}, false, nil
	}
	return a.store.Find(ctx, id)
}

func cloneMap(src map[string]any) map[string]any {
	if src == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = deepCloneAny(v)
	}
	return out
}

type cloneVisitKey struct {
	ptr uintptr
	typ reflect.Type
}

func deepCloneAny(v any) any {
	if v == nil {
		return nil
	}
	switch val := v.(type) {
	case bool, string,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64, uintptr,
		float32, float64, complex64, complex128,
		time.Time, json.Number:
		return v
	case map[string]any:
		if val == nil {
			return map[string]any(nil)
		}
		out := make(map[string]any, len(val))
		for k, elem := range val {
			out[k] = deepCloneAny(elem)
		}
		return out
	case []any:
		if val == nil {
			return []any(nil)
		}
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = deepCloneAny(elem)
		}
		return out
	case []string:
		if val == nil {
			return []string(nil)
		}
		out := make([]string, len(val))
		copy(out, val)
		return out
	case []byte:
		if val == nil {
			return []byte(nil)
		}
		out := make([]byte, len(val))
		copy(out, val)
		return out
	case *time.Time:
		return cloneTimePtr(val)
	default:
		seen := make(map[cloneVisitKey]reflect.Value)
		return deepCloneReflect(reflect.ValueOf(v), seen).Interface()
	}
}

var timeType = reflect.TypeOf(time.Time{})

func deepCloneReflect(rv reflect.Value, seen map[cloneVisitKey]reflect.Value) reflect.Value {
	if !rv.IsValid() {
		return rv
	}
	switch rv.Kind() {
	case reflect.Interface:
		if rv.IsNil() {
			return reflect.Zero(rv.Type())
		}
		clonedElem := deepCloneReflect(rv.Elem(), seen)
		out := reflect.New(rv.Type()).Elem()
		out.Set(clonedElem)
		return out

	case reflect.Map:
		if rv.IsNil() {
			return reflect.Zero(rv.Type())
		}
		key := cloneVisitKey{ptr: rv.Pointer(), typ: rv.Type()}
		if existing, ok := seen[key]; ok {
			return existing
		}
		out := reflect.MakeMapWithSize(rv.Type(), rv.Len())
		seen[key] = out
		iter := rv.MapRange()
		for iter.Next() {
			k := deepCloneReflect(iter.Key(), seen)
			v := deepCloneReflect(iter.Value(), seen)
			out.SetMapIndex(k, v)
		}
		return out

	case reflect.Slice:
		if rv.IsNil() {
			return reflect.Zero(rv.Type())
		}
		key := cloneVisitKey{ptr: rv.Pointer(), typ: rv.Type()}
		if existing, ok := seen[key]; ok && existing.Len() == rv.Len() {
			return existing
		}
		out := reflect.MakeSlice(rv.Type(), rv.Len(), rv.Len())
		seen[key] = out
		for i := 0; i < rv.Len(); i++ {
			out.Index(i).Set(deepCloneReflect(rv.Index(i), seen))
		}
		return out

	case reflect.Array:
		out := reflect.New(rv.Type()).Elem()
		for i := 0; i < rv.Len(); i++ {
			out.Index(i).Set(deepCloneReflect(rv.Index(i), seen))
		}
		return out

	case reflect.Pointer:
		if rv.IsNil() {
			return reflect.Zero(rv.Type())
		}
		key := cloneVisitKey{ptr: rv.Pointer(), typ: rv.Type()}
		if existing, ok := seen[key]; ok {
			return existing
		}
		out := reflect.New(rv.Type().Elem())
		seen[key] = out
		out.Elem().Set(deepCloneReflect(rv.Elem(), seen))
		return out

	case reflect.Struct:
		if rv.Type() == timeType {
			return rv
		}
		out := reflect.New(rv.Type()).Elem()
		out.Set(rv)
		for i := 0; i < rv.NumField(); i++ {
			if out.Field(i).CanSet() {
				out.Field(i).Set(deepCloneReflect(rv.Field(i), seen))
			}
		}
		return out

	default:
		return rv
	}
}
