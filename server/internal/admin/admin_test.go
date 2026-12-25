package admin

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/limits"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
)

type fakeStore struct {
	accounts map[ids.ID]*store.AdminAccount
	codes    map[string]store.AdminCode
	deleted  []ids.ID
}

func newFake() *fakeStore {
	return &fakeStore{accounts: map[ids.ID]*store.AdminAccount{}, codes: map[string]store.AdminCode{}}
}

func (f *fakeStore) AdminCounts(context.Context, int64) (store.AdminCounts, error) {
	return store.AdminCounts{Accounts: int64(len(f.accounts))}, nil
}
func (f *fakeStore) AdminDatabaseBytes(context.Context) (int64, error) {
	return 0, store.ErrNoDatabaseSize
}
func (f *fakeStore) AdminAccounts(_ context.Context, limit, skip int) ([]store.AdminAccount, error) {
	var out []store.AdminAccount
	for _, a := range f.accounts {
		out = append(out, *a)
	}
	return out, nil
}
func (f *fakeStore) AdminFindAccounts(_ context.Context, start string, limit, skip int) ([]store.AdminAccount, error) {
	var out []store.AdminAccount
	for id, a := range f.accounts {
		if strings.HasPrefix(id.String(), start) || strings.HasPrefix(a.Username, start) {
			out = append(out, *a)
		}
	}
	return out, nil
}
func (f *fakeStore) AdminFriends(context.Context, int64) (store.AdminFriends, error) {
	return store.AdminFriends{Friendships: 3, Requests: 1}, nil
}
func (f *fakeStore) AdminRooms(context.Context) ([]store.AdminRoom, error) {
	return []store.AdminRoom{{CreatedMs: 5, Members: 2}, {CreatedMs: 6, Plan: "pro", Members: 9}}, nil
}
func (f *fakeStore) AdminAccount(_ context.Context, id ids.ID) (store.Account, []store.AdminDevice, store.AdminUsage, error) {
	a, ok := f.accounts[id]
	if !ok {
		return store.Account{}, nil, store.AdminUsage{}, store.ErrNotFound
	}
	devs := []store.AdminDevice{{ID: ids.New(), AddedMs: 1}, {ID: ids.New(), AddedMs: 2}, {ID: ids.New(), AddedMs: 3}, {ID: ids.New(), AddedMs: 4}}
	return store.Account{ID: id, Plan: a.Plan, CreatedMs: a.CreatedMs}, devs, store.AdminUsage{}, nil
}
func (f *fakeStore) AdminSetPlan(_ context.Context, id ids.ID, plan string) error {
	a, ok := f.accounts[id]
	if !ok {
		return store.ErrNotFound
	}
	a.Plan = plan
	return nil
}
func (f *fakeStore) AdminDeleteAccount(_ context.Context, id ids.ID) error {
	if _, ok := f.accounts[id]; !ok {
		return store.ErrNotFound
	}
	delete(f.accounts, id)
	f.deleted = append(f.deleted, id)
	return nil
}
func (f *fakeStore) AdminRegistrationCodes(context.Context) ([]store.AdminCode, error) {
	var out []store.AdminCode
	for _, c := range f.codes {
		out = append(out, c)
	}
	return out, nil
}
func (f *fakeStore) AdminDeleteRegistrationCode(_ context.Context, hash []byte) error {
	k := hex.EncodeToString(hash)
	if _, ok := f.codes[k]; !ok {
		return store.ErrNotFound
	}
	delete(f.codes, k)
	return nil
}
func (f *fakeStore) AdminActivity(context.Context, int64) (store.AdminActivity, error) {
	return store.AdminActivity{Ops: []store.AdminDay{{Day: 20000, N: 5}}}, nil
}
func (f *fakeStore) AdminDeviceSightings(context.Context) ([]store.AdminSighting, error) {
	var out []store.AdminSighting
	for id := range f.accounts {
		out = append(out, store.AdminSighting{AccountID: id, LastSeenMs: 7}, store.AdminSighting{AccountID: id})
	}
	return out, nil
}
func (f *fakeStore) CreateRegistrationCode(_ context.Context, hash []byte, created, expires int64) error {
	f.codes[hex.EncodeToString(hash)] = store.AdminCode{Hash: hash, CreatedMs: created, ExpiresMs: expires}
	return nil
}
func (f *fakeStore) Dialect() string { return "sqlite" }

const host = "127.0.0.1:7070"

type harness struct {
	t      *testing.T
	h      http.Handler
	db     *fakeStore
	cookie string
}

func newHarness(t *testing.T) *harness {
	token := bytes.Repeat([]byte{7}, 32)
	db := newFake()
	h := New(Deps{
		DB: db, Plans: limits.DefaultPlans(), Registration: "invite", Token: token, Host: host,
		Now: func() time.Time { return time.UnixMilli(20000*86400000 + 5000) },
	})
	return &harness{t: t, h: h, db: db, cookie: hex.EncodeToString(token)}
}

func (h *harness) do(method, path, body string, edit func(*http.Request)) *httptest.ResponseRecorder {
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, "http://"+host+path, nil)
	} else {
		r = httptest.NewRequest(method, "http://"+host+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("Origin", "http://"+host)
	r.AddCookie(&http.Cookie{Name: cookieName, Value: h.cookie})
	if edit != nil {
		edit(r)
	}
	w := httptest.NewRecorder()
	h.h.ServeHTTP(w, r)
	return w
}

func TestLockedWithoutCookie(t *testing.T) {
	h := newHarness(t)
	w := h.do("GET", "/api/overview", "", func(r *http.Request) { r.Header.Del("Cookie") })
	if w.Code != 401 {
		t.Fatalf("no cookie: %d", w.Code)
	}
	w = h.do("GET", "/api/overview", "", func(r *http.Request) {
		r.Header.Del("Cookie")
		r.AddCookie(&http.Cookie{Name: cookieName, Value: strings.Repeat("00", 32)})
	})
	if w.Code != 401 {
		t.Fatalf("wrong cookie: %d", w.Code)
	}
	// The page itself loads, so it can say how to unlock.
	if w := h.do("GET", "/", "", func(r *http.Request) { r.Header.Del("Cookie") }); w.Code != 200 || !strings.Contains(w.Body.String(), "Koda Cloud admin") {
		t.Fatalf("page: %d", w.Code)
	}
}

func TestOpenSetsCookie(t *testing.T) {
	h := newHarness(t)
	w := h.do("GET", OpenPath+"?t="+h.cookie, "", func(r *http.Request) { r.Header.Del("Cookie") })
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	ck := w.Result().Cookies()
	if len(ck) != 1 || ck[0].Value != h.cookie || !ck[0].HttpOnly || ck[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie %+v", ck)
	}
	if w := h.do("GET", OpenPath+"?t=nope", "", nil); w.Code != 401 {
		t.Fatalf("bad token: %d", w.Code)
	}
}

func TestWrongHostRefused(t *testing.T) {
	h := newHarness(t)
	w := h.do("GET", "/api/overview", "", func(r *http.Request) { r.Host = "evil.example:7070" })
	if w.Code != http.StatusMisdirectedRequest {
		t.Fatalf("%d", w.Code)
	}
}

func TestChangesNeedOwnOrigin(t *testing.T) {
	h := newHarness(t)
	id := ids.New()
	h.db.accounts[id] = &store.AdminAccount{ID: id}
	for _, origin := range []string{"", "http://evil.example", "null"} {
		w := h.do("PUT", "/api/accounts/"+id.String()+"/plan", `{"plan":"pro"}`, func(r *http.Request) { r.Header.Set("Origin", origin) })
		if w.Code != 403 {
			t.Fatalf("origin %q: %d", origin, w.Code)
		}
	}
	w := h.do("PUT", "/api/accounts/"+id.String()+"/plan", `{"plan":"pro"}`, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") })
	if w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("text body: %d", w.Code)
	}
	if h.db.accounts[id].Plan != "" {
		t.Fatal("a refused change was applied")
	}
}

func TestPlans(t *testing.T) {
	h := newHarness(t)
	id := ids.New()
	h.db.accounts[id] = &store.AdminAccount{ID: id}
	if w := h.do("PUT", "/api/accounts/"+id.String()+"/plan", `{"plan":"gold"}`, nil); w.Code != 400 {
		t.Fatalf("unknown plan: %d", w.Code)
	}
	if w := h.do("PUT", "/api/accounts/"+id.String()+"/plan", `{"plan":"pro","x":1}`, nil); w.Code != 400 {
		t.Fatalf("unknown field: %d", w.Code)
	}
	w := h.do("PUT", "/api/accounts/"+id.String()+"/plan", `{"plan":"pro"}`, nil)
	if w.Code != 200 || h.db.accounts[id].Plan != "pro" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var out struct {
		Account accountView  `json:"account"`
		Devices []deviceView `json:"devices"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	// Pro allows 10 devices: none of the 4 is read-only.
	if out.Account.Plan != "pro" || out.Account.DeviceLimit != 10 || out.Devices[3].ReadOnly {
		t.Fatalf("%+v", out)
	}
	// Back to the default: free allows 3, so the fourth device is read-only.
	w = h.do("PUT", "/api/accounts/"+id.String()+"/plan", `{"plan":""}`, nil)
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Account.Plan != "free" || out.Account.PlanSet || !out.Devices[3].ReadOnly || out.Devices[2].ReadOnly {
		t.Fatalf("%+v", out)
	}
	if w := h.do("PUT", "/api/accounts/nope/plan", `{"plan":"pro"}`, nil); w.Code != 400 {
		t.Fatalf("bad id: %d", w.Code)
	}
	if w := h.do("PUT", "/api/accounts/"+ids.New().String()+"/plan", `{"plan":"pro"}`, nil); w.Code != 404 {
		t.Fatalf("unknown account: %d", w.Code)
	}
}

func TestDeleteNeedsConfirmation(t *testing.T) {
	h := newHarness(t)
	id := ids.New()
	h.db.accounts[id] = &store.AdminAccount{ID: id}
	for _, c := range []string{"", id.String()[:ConfirmChars-1], "zzzzzz"} {
		if w := h.do("DELETE", "/api/accounts/"+id.String(), `{"confirm":"`+c+`"}`, nil); w.Code != 400 {
			t.Fatalf("confirm %q: %d", c, w.Code)
		}
	}
	if len(h.db.deleted) != 0 {
		t.Fatal("deleted without confirmation")
	}
	w := h.do("DELETE", "/api/accounts/"+id.String(), `{"confirm":"`+id.String()[:ConfirmChars]+`"}`, nil)
	if w.Code != 200 || len(h.db.deleted) != 1 || h.db.deleted[0] != id {
		t.Fatalf("%d %v", w.Code, h.db.deleted)
	}
}

func TestCodes(t *testing.T) {
	h := newHarness(t)
	for _, body := range []string{`{"days":0}`, `{"days":366}`, `{"days":"7"}`, `{}`} {
		if w := h.do("POST", "/api/codes", body, nil); w.Code != 400 {
			t.Fatalf("%s: %d", body, w.Code)
		}
	}
	w := h.do("POST", "/api/codes", `{"days":7}`, nil)
	var made struct {
		Code      string `json:"code"`
		ID        string `json:"id"`
		ExpiresMs int64  `json:"expires_ms"`
		CreatedMs int64  `json:"created_ms"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &made); err != nil || w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(made.Code) != 24 || made.ExpiresMs-made.CreatedMs != 7*86400000 {
		t.Fatalf("%+v", made)
	}
	// The store keeps the hash, never the code.
	if k, ok := h.db.codes[made.ID]; !ok || bytes.Contains(k.Hash, []byte(made.Code)) || len(k.Hash) != 32 {
		t.Fatalf("stored %v", h.db.codes)
	}
	list := h.do("GET", "/api/codes", "", nil).Body.String()
	if strings.Contains(list, made.Code) || !strings.Contains(list, made.ID) {
		t.Fatalf("list shows the code or misses it: %s", list)
	}
	if w := h.do("DELETE", "/api/codes/"+made.ID, "", nil); w.Code != 200 {
		t.Fatalf("withdraw: %d", w.Code)
	}
	if w := h.do("DELETE", "/api/codes/"+made.ID, "", nil); w.Code != 404 {
		t.Fatalf("second withdraw: %d", w.Code)
	}
	if w := h.do("DELETE", "/api/codes/xyz", "", nil); w.Code != 400 {
		t.Fatalf("bad id: %d", w.Code)
	}
}

func TestOverview(t *testing.T) {
	h := newHarness(t)
	id := ids.New()
	h.db.accounts[id] = &store.AdminAccount{ID: id}
	w := h.do("GET", "/api/overview", "", nil)
	var out struct {
		Activity []dayView `json:"activity"`
		Field    []struct {
			ID   string  `json:"id"`
			Seen []int64 `json:"seen"`
		} `json:"field"`
		DatabaseBytes *int64           `json:"database_bytes"`
		Friends       map[string]int64 `json:"friends"`
		Rooms         []roomView       `json:"rooms"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(out.Activity) != activityDays || out.Activity[activityDays-1].Day != 20000 || out.Activity[activityDays-1].Ops != 5 {
		t.Fatalf("activity %+v", out.Activity)
	}
	if len(out.Field) != 1 || out.Field[0].ID != id.String() || len(out.Field[0].Seen) != 2 || out.DatabaseBytes != nil {
		t.Fatalf("%+v", out)
	}
	// How many fit in a room comes from its host's plan.
	if out.Friends["friendships"] != 3 || len(out.Rooms) != 2 || out.Rooms[0].Size != 2 || out.Rooms[1].Size != 20 {
		t.Fatalf("friends %+v rooms %+v", out.Friends, out.Rooms)
	}
	if got := w.Header().Get("Content-Security-Policy"); !strings.Contains(got, "default-src 'none'") {
		t.Fatalf("csp %q", got)
	}
}

func TestFindAccounts(t *testing.T) {
	h := newHarness(t)
	a, b := ids.New(), ids.New()
	h.db.accounts[a] = &store.AdminAccount{ID: a, Username: "ada_l"}
	h.db.accounts[b] = &store.AdminAccount{ID: b}
	for q, want := range map[string]int{"": 2, "%40Ada": 1, "+ada_l+": 1, b.String(): 1, "zz_none": 0, strings.Repeat("a", 5000): 0} {
		w := h.do("GET", "/api/accounts?q="+q, "", nil)
		var out struct {
			Accounts []accountView `json:"accounts"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 || len(out.Accounts) != want {
			t.Fatalf("q %.30q: %d %s", q, w.Code, w.Body)
		}
	}
}

func TestBodyBounded(t *testing.T) {
	h := newHarness(t)
	big := `{"days":7,"pad":"` + strings.Repeat("x", maxBody) + `"}`
	if w := h.do("POST", "/api/codes", big, nil); w.Code != 400 {
		t.Fatalf("%d", w.Code)
	}
}

func FuzzDecode(f *testing.F) {
	for _, s := range []string{`{"plan":"pro"}`, `{"days":7}`, `{"confirm":"abcdef"}`, `{}`, `[]`, `{"days":1e309}`, `{"plan":"a"}{"plan":"b"}`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		var v struct {
			Plan    string `json:"plan"`
			Days    int    `json:"days"`
			Confirm string `json:"confirm"`
		}
		_ = decode(r, &v)
	})
}
