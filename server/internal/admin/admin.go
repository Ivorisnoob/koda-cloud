// Package admin is the operator's console: a small web page and JSON API that
// `koda-cloud admin` serves on a loopback address of the operator's own
// computer, against the server's database (docs/server.md section 7). It is
// never part of the public server.
//
// It sees what the operator could read from the database anyway: counts,
// sizes, times, plans and usernames. Nothing it serves is a ciphertext, a key
// or a device's name, and it does not say who is friends or in a room with
// whom, which the operator's work never needs.
package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/limits"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
)

//go:embed ui
var uiFiles embed.FS

// Limits on what the console reads and accepts.
const (
	maxBody        = 4 << 10  // every request body
	maxStatusBody  = 64 << 10 // the public server's status answer
	activityDays   = 30
	maxCodeDays    = 365
	cookieName     = "koda_admin"
	statusTimeout  = 10 * time.Second
	requestTimeout = 30 * time.Second
)

// Store is what the console needs from the database.
type Store interface {
	AdminCounts(ctx context.Context, nowMs int64) (store.AdminCounts, error)
	AdminDatabaseBytes(ctx context.Context) (int64, error)
	AdminAccounts(ctx context.Context, limit, skip int) ([]store.AdminAccount, error)
	AdminFindAccounts(ctx context.Context, start string, limit, skip int) ([]store.AdminAccount, error)
	AdminAccount(ctx context.Context, id ids.ID) (store.Account, []store.AdminDevice, store.AdminUsage, error)
	AdminSetPlan(ctx context.Context, id ids.ID, plan string) error
	AdminDeleteAccount(ctx context.Context, id ids.ID) error
	AdminRegistrationCodes(ctx context.Context) ([]store.AdminCode, error)
	AdminDeleteRegistrationCode(ctx context.Context, hash []byte) error
	AdminActivity(ctx context.Context, sinceMs int64) (store.AdminActivity, error)
	AdminDeviceSightings(ctx context.Context) ([]store.AdminSighting, error)
	AdminFriends(ctx context.Context, nowMs int64) (store.AdminFriends, error)
	AdminRooms(ctx context.Context) ([]store.AdminRoom, error)
	CreateRegistrationCode(ctx context.Context, hash []byte, createdMs, expiresMs int64) error
	Dialect() string
}

// Deps configures the console.
type Deps struct {
	DB           Store
	Plans        limits.Plans
	Registration string
	// Token is the secret that opens the console, made fresh at every start.
	Token []byte
	// Host is the host:port the console listens on; other Host headers are
	// refused, so a page on another site cannot reach it by DNS rebinding.
	Host string
	// Server is the public server's https origin, whose /v1/status the
	// console shows, or "".
	Server string
	// Client fetches the public status; nil uses a client with a timeout.
	Client *http.Client
	Now    func() time.Time
}

type console struct {
	Deps
	cookie string
}

// OpenPath is the path that trades the token for the console's cookie.
const OpenPath = "/open"

// New returns the console's handler.
func New(d Deps) http.Handler {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Client == nil {
		d.Client = &http.Client{Timeout: statusTimeout}
	}
	c := &console{Deps: d, cookie: hex.EncodeToString(d.Token)}
	ui, err := fs.Sub(uiFiles, "ui")
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(ui))
	mux.HandleFunc("GET "+OpenPath, c.open)
	mux.HandleFunc("GET /api/overview", c.api(c.overview))
	mux.HandleFunc("GET /api/live", c.api(c.live))
	mux.HandleFunc("GET /api/accounts", c.api(c.accounts))
	mux.HandleFunc("GET /api/accounts/{id}", c.api(c.account))
	mux.HandleFunc("PUT /api/accounts/{id}/plan", c.api(c.setPlan))
	mux.HandleFunc("DELETE /api/accounts/{id}", c.api(c.deleteAccount))
	mux.HandleFunc("GET /api/codes", c.api(c.codes))
	mux.HandleFunc("POST /api/codes", c.api(c.createCode))
	mux.HandleFunc("DELETE /api/codes/{hash}", c.api(c.deleteCode))
	return c.guard(mux)
}

// guard refuses other hosts and sets the headers every answer carries.
func (c *console) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if r.Host != c.Host {
			http.Error(w, "wrong host", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// open trades the printed token for a cookie and goes to the console, so the
// token leaves the address bar and the history.
func (c *console) open(w http.ResponseWriter, r *http.Request) {
	t := r.URL.Query().Get("t")
	if subtle.ConstantTimeCompare([]byte(t), []byte(c.cookie)) != 1 {
		http.Error(w, "This link has expired. Open the link koda-cloud admin printed when it started.", http.StatusUnauthorized)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: c.cookie, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

type apiError struct {
	status int
	msg    string
}

func (e *apiError) Error() string { return e.msg }

func fail(status int, msg string) error { return &apiError{status, msg} }

// api checks the cookie, and for a change its origin and type, then runs fn
// and writes its answer as JSON.
func (c *console) api(fn func(*http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ck, err := r.Cookie(cookieName)
		if err != nil || subtle.ConstantTimeCompare([]byte(ck.Value), []byte(c.cookie)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Open the link koda-cloud admin printed when it started."})
			return
		}
		if r.Method != http.MethodGet {
			if r.Header.Get("Origin") != "http://"+c.Host {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "Changes are accepted only from the console's own page."})
				return
			}
			if r.Body != nil && r.ContentLength != 0 && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Send JSON."})
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		out, err := fn(r.WithContext(ctx))
		if err != nil {
			var ae *apiError
			switch {
			case errors.As(err, &ae):
				writeJSON(w, ae.status, map[string]string{"error": ae.msg})
			case errors.Is(err, store.ErrNotFound):
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "Not found. It may have been deleted."})
			default:
				slog.Warn("admin", "route", r.Pattern, "error", err.Error())
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "The database did not answer. Check the connection and try again."})
			}
			return
		}
		writeJSON(w, http.StatusOK, out)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// decode reads a JSON body strictly: one object, no unknown fields.
func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fail(http.StatusBadRequest, "The request was not understood.")
	}
	if dec.More() {
		return fail(http.StatusBadRequest, "The request was not understood.")
	}
	return nil
}

type planView struct {
	Name string `json:"name"`
	limits.Plan
}

func (c *console) plans() []planView {
	out := make([]planView, 0, len(c.Plans.ByName))
	for name, p := range c.Plans.ByName {
		out = append(out, planView{name, p})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Devices != out[j].Devices {
			return out[i].Devices < out[j].Devices
		}
		return out[i].Name < out[j].Name
	})
	return out
}

type dayView struct {
	Day      int64 `json:"day"`
	Ops      int64 `json:"ops"`
	Accounts int64 `json:"accounts"`
	Devices  int64 `json:"devices"`
	Friends  int64 `json:"friends"`
}

// roomView is one open room: how many are in it and how many fit, never who.
type roomView struct {
	CreatedMs int64 `json:"created_ms"`
	Members   int64 `json:"members"`
	Size      int   `json:"size"`
}

func (c *console) overview(r *http.Request) (any, error) {
	now := c.Now()
	ctx := r.Context()
	counts, err := c.DB.AdminCounts(ctx, now.UnixMilli())
	if err != nil {
		return nil, err
	}
	var dbBytes *int64
	if n, err := c.DB.AdminDatabaseBytes(ctx); err == nil {
		dbBytes = &n
	} else if !errors.Is(err, store.ErrNoDatabaseSize) {
		return nil, err
	}
	today := now.UnixMilli() / 86400000
	first := today - activityDays + 1
	act, err := c.DB.AdminActivity(ctx, first*86400000-1)
	if err != nil {
		return nil, err
	}
	days := make([]dayView, activityDays)
	for i := range days {
		days[i].Day = first + int64(i)
	}
	put := func(list []store.AdminDay, set func(*dayView, int64)) {
		for _, d := range list {
			if i := d.Day - first; i >= 0 && i < activityDays {
				set(&days[i], d.N)
			}
		}
	}
	put(act.Ops, func(v *dayView, n int64) { v.Ops = n })
	put(act.Accounts, func(v *dayView, n int64) { v.Accounts = n })
	put(act.Devices, func(v *dayView, n int64) { v.Devices = n })
	put(act.Friends, func(v *dayView, n int64) { v.Friends = n })
	friends, err := c.DB.AdminFriends(ctx, now.UnixMilli())
	if err != nil {
		return nil, err
	}
	open, err := c.DB.AdminRooms(ctx)
	if err != nil {
		return nil, err
	}
	rooms := make([]roomView, len(open))
	for i, r := range open {
		_, plan := c.Plans.For(r.Plan)
		rooms[i] = roomView{r.CreatedMs, r.Members, plan.RoomSize}
	}
	sightings, err := c.DB.AdminDeviceSightings(ctx)
	if err != nil {
		return nil, err
	}
	// The field: each account's active devices, by when each was last seen.
	type group struct {
		ID       string  `json:"id"`
		Username string  `json:"username"`
		Seen     []int64 `json:"seen"`
	}
	field := []group{}
	for _, s := range sightings {
		id := s.AccountID.String()
		if len(field) == 0 || field[len(field)-1].ID != id {
			field = append(field, group{ID: id, Username: s.Username})
		}
		g := &field[len(field)-1]
		g.Seen = append(g.Seen, s.LastSeenMs)
	}
	return map[string]any{
		"field":          field,
		"now_ms":         now.UnixMilli(),
		"dialect":        c.DB.Dialect(),
		"database_bytes": dbBytes,
		"registration":   c.Registration,
		"default_plan":   c.Plans.Default,
		"plans":          c.plans(),
		"server":         c.Server,
		"counts": map[string]int64{
			"accounts": counts.Accounts, "active_devices": counts.ActiveDevices, "removed_devices": counts.RemovedDevices,
			"sync_bytes": counts.SyncBytes, "blob_bytes": counts.BlobBytes, "ops": counts.Ops, "snapshots": counts.Snapshots,
			"sessions": counts.Sessions, "pairings": counts.Mailboxes, "open_codes": counts.OpenCodes,
			"seen_day": counts.SeenDay, "seen_week": counts.SeenWeek, "seen_month": counts.SeenMonth,
		},
		"friends": map[string]int64{
			"usernames": friends.Usernames, "friendships": friends.Friendships, "with_friends": friends.WithFriends,
			"requests": friends.Requests, "invites": friends.Invites, "blocks": friends.Blocks,
			"shared_playlists": friends.SharedPlaylists, "playlist_accounts": friends.PlaylistAccounts,
			"devices": friends.FriendDevices, "mail": friends.Mail, "mail_bytes": friends.MailBytes,
			"mail_devices": friends.MailDevices, "oldest_mail_ms": friends.OldestMailMs,
		},
		"rooms":    rooms,
		"activity": days,
	}, nil
}

// live fetches the public server's status, so the console shows what the
// apps see. The answer is checked to be JSON and passed on as it is.
func (c *console) live(r *http.Request) (any, error) {
	if c.Server == "" {
		return map[string]any{"configured": false}, nil
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, c.Server+"/v1/status", nil)
	if err != nil {
		return nil, err
	}
	start := c.Now()
	resp, err := c.Client.Do(req)
	if err != nil {
		return map[string]any{"configured": true, "reachable": false, "error": "The server did not answer. It may be asleep or down."}, nil
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxStatusBody+1))
	elapsed := c.Now().Sub(start).Milliseconds()
	if err != nil || len(body) > maxStatusBody || !json.Valid(body) || resp.StatusCode != http.StatusOK {
		return map[string]any{"configured": true, "reachable": false, "error": "The server answered " + strconv.Itoa(resp.StatusCode) + " instead of its status."}, nil
	}
	return map[string]any{"configured": true, "reachable": true, "ms": elapsed, "status": json.RawMessage(body)}, nil
}

type accountView struct {
	ID            string `json:"id"`
	Username      string `json:"username"`
	Friends       int64  `json:"friends"`
	FriendLimit   int    `json:"friend_limit"`
	CreatedMs     int64  `json:"created_ms"`
	Plan          string `json:"plan"`
	PlanSet       bool   `json:"plan_set"`
	SyncBytes     int64  `json:"sync_bytes"`
	SyncLimit     int64  `json:"sync_limit"`
	BlobBytes     int64  `json:"blob_bytes"`
	BlobLimit     int64  `json:"blob_limit"`
	Devices       int64  `json:"devices"`
	DeviceLimit   int    `json:"device_limit"`
	AllDevices    int64  `json:"all_devices"`
	LastSeenMs    int64  `json:"last_seen_ms"`
	ChainSeq      int64  `json:"chain_seq"`
	Epoch         int64  `json:"epoch"`
	PlanInConfig  bool   `json:"plan_in_config"`
	StoredPlanRaw string `json:"stored_plan"`
}

func (c *console) view(a store.AdminAccount) accountView {
	name, plan := c.Plans.For(a.Plan)
	_, known := c.Plans.ByName[a.Plan]
	return accountView{
		ID: a.ID.String(), Username: a.Username, Friends: a.Friends, FriendLimit: plan.Friends, CreatedMs: a.CreatedMs, Plan: name, PlanSet: a.Plan != "",
		SyncBytes: a.SyncBytes, SyncLimit: plan.SyncBytes(), BlobBytes: a.BlobBytes, BlobLimit: int64(plan.BlobMB) << 20,
		Devices: a.ActiveDevices, DeviceLimit: plan.Devices, AllDevices: a.AllDevices, LastSeenMs: a.LastSeenMs,
		ChainSeq: a.ChainSeq, Epoch: a.Epoch, PlanInConfig: a.Plan == "" || known, StoredPlanRaw: a.Plan,
	}
}

const pageSize = 100

func (c *console) accounts(r *http.Request) (any, error) {
	skip := 0
	if s := r.URL.Query().Get("skip"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > 1<<30 {
			return nil, fail(http.StatusBadRequest, "skip must be a count.")
		}
		skip = n
	}
	// q finds accounts by the start of a username or of an id. Something
	// longer than either starts none.
	q := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q"))), "@")
	var list []store.AdminAccount
	var err error
	switch {
	case q == "":
		list, err = c.DB.AdminAccounts(r.Context(), pageSize+1, skip)
	case len(q) <= ids.TextSize:
		list, err = c.DB.AdminFindAccounts(r.Context(), q, pageSize+1, skip)
	}
	if err != nil {
		return nil, err
	}
	more := len(list) > pageSize
	if more {
		list = list[:pageSize]
	}
	out := make([]accountView, len(list))
	for i, a := range list {
		out[i] = c.view(a)
	}
	return map[string]any{"accounts": out, "more": more, "skip": skip}, nil
}

func pathID(r *http.Request) (ids.ID, error) {
	id, err := ids.Parse(r.PathValue("id"))
	if err != nil {
		return id, fail(http.StatusBadRequest, "That is not an account id.")
	}
	return id, nil
}

type deviceView struct {
	ID         string `json:"id"`
	AddedMs    int64  `json:"added_ms"`
	RemovedMs  int64  `json:"removed_ms"`
	LastSeenMs int64  `json:"last_seen_ms"`
	ReadOnly   bool   `json:"read_only"`
	Mail       int64  `json:"mail"`
}

func (c *console) account(r *http.Request) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	a, devs, usage, err := c.DB.AdminAccount(r.Context(), id)
	if err != nil {
		return nil, err
	}
	active := int64(0)
	var last int64
	for _, d := range devs {
		if d.RemovedMs == 0 {
			active++
		}
		last = max(last, d.LastSeenMs)
	}
	v := c.view(store.AdminAccount{
		ID: a.ID, CreatedMs: a.CreatedMs, Plan: a.Plan, SyncBytes: a.SyncBytes, BlobBytes: a.BlobBytes,
		Epoch: int64(a.Epoch), ChainSeq: int64(a.ChainSeq), ActiveDevices: active, AllDevices: int64(len(devs)), LastSeenMs: last,
		Username: usage.Username, Friends: usage.Friends,
	})
	dv := make([]deviceView, len(devs))
	pos := 0
	for i, d := range devs {
		dv[i] = deviceView{ID: d.ID.String(), AddedMs: d.AddedMs, RemovedMs: d.RemovedMs, LastSeenMs: d.LastSeenMs, Mail: d.Mail}
		if d.RemovedMs == 0 {
			dv[i].ReadOnly = pos >= v.DeviceLimit
			pos++
		}
	}
	_, plan := c.Plans.For(a.Plan)
	return map[string]any{
		"account": v, "devices": dv, "ops": usage.Ops, "snapshots": usage.Snapshots, "plans": c.plans(), "default_plan": c.Plans.Default,
		"requests": usage.Requests, "rooms": usage.Rooms, "room_limit": plan.OpenRooms,
		"shared_playlists": usage.SharedPlaylists, "shared_playlist_limit": plan.SharedPlaylists,
	}, nil
}

func (c *console) setPlan(r *http.Request) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var req struct {
		Plan string `json:"plan"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.Plan != "" {
		if _, ok := c.Plans.ByName[req.Plan]; !ok {
			return nil, fail(http.StatusBadRequest, "There is no plan called "+strconv.Quote(req.Plan)+" in this configuration.")
		}
	}
	if err := c.DB.AdminSetPlan(r.Context(), id, req.Plan); err != nil {
		return nil, err
	}
	slog.Info("admin: plan changed")
	return c.account(r)
}

func (c *console) deleteAccount(r *http.Request) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var req struct {
		Confirm string `json:"confirm"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	// The person types the id's first characters: a stray click deletes nothing.
	if len(req.Confirm) < ConfirmChars || !strings.HasPrefix(id.String(), req.Confirm) {
		return nil, fail(http.StatusBadRequest, "Type the first "+strconv.Itoa(ConfirmChars)+" characters of the account id to delete it.")
	}
	if err := c.DB.AdminDeleteAccount(r.Context(), id); err != nil {
		return nil, err
	}
	slog.Info("admin: account deleted")
	return map[string]bool{"deleted": true}, nil
}

// ConfirmChars is how much of an account id deleting it asks for.
const ConfirmChars = 6

type codeView struct {
	ID        string `json:"id"`
	CreatedMs int64  `json:"created_ms"`
	ExpiresMs int64  `json:"expires_ms"`
	UsedMs    int64  `json:"used_ms"`
}

func (c *console) codes(r *http.Request) (any, error) {
	list, err := c.DB.AdminRegistrationCodes(r.Context())
	if err != nil {
		return nil, err
	}
	out := make([]codeView, len(list))
	for i, k := range list {
		out[i] = codeView{hex.EncodeToString(k.Hash), k.CreatedMs, k.ExpiresMs, k.UsedMs}
	}
	return map[string]any{"codes": out, "registration": c.Registration, "now_ms": c.Now().UnixMilli()}, nil
}

func (c *console) createCode(r *http.Request) (any, error) {
	var req struct {
		Days int `json:"days"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.Days < 1 || req.Days > maxCodeDays {
		return nil, fail(http.StatusBadRequest, "A code lasts between 1 and 365 days.")
	}
	code, hash := NewRegistrationCode()
	now := c.Now()
	expires := now.Add(time.Duration(req.Days) * 24 * time.Hour)
	if err := c.DB.CreateRegistrationCode(r.Context(), hash, now.UnixMilli(), expires.UnixMilli()); err != nil {
		return nil, err
	}
	return map[string]any{"code": code, "id": hex.EncodeToString(hash), "created_ms": now.UnixMilli(), "expires_ms": expires.UnixMilli()}, nil
}

func (c *console) deleteCode(r *http.Request) (any, error) {
	hash, err := hex.DecodeString(r.PathValue("hash"))
	if err != nil || len(hash) != sha256.Size {
		return nil, fail(http.StatusBadRequest, "That is not a code id.")
	}
	if err := c.DB.AdminDeleteRegistrationCode(r.Context(), hash); err != nil {
		return nil, err
	}
	return map[string]bool{"deleted": true}, nil
}

var codeEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// NewRegistrationCode makes a registration code (24 characters, 120 bits)
// and the hash the server stores in its place.
func NewRegistrationCode() (code string, hash []byte) {
	raw := make([]byte, 15)
	_, _ = rand.Read(raw)
	code = codeEncoding.EncodeToString(raw)
	h := sha256.Sum256([]byte(code))
	return code, h[:]
}
