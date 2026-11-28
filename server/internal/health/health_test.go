package health

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Ivorisnoob/koda-cloud/server/internal/limits"
)

type fakeDB struct{ err error }

func (f *fakeDB) Ping(context.Context) error { return f.err }

func TestPing(t *testing.T) {
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		rec := httptest.NewRecorder()
		Ping(rec, httptest.NewRequest(m, "/ping", nil))
		if rec.Code != 200 || rec.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
			t.Fatalf("%s: %d %v", m, rec.Code, rec.Header())
		}
		want := "pong"
		if m == http.MethodHead {
			want = ""
		}
		if rec.Body.String() != want {
			t.Fatalf("%s body %q", m, rec.Body.String())
		}
	}
}

func get(t *testing.T, s *Status) Report {
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/status", nil))
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("%d %v", rec.Code, rec.Header())
	}
	var r Report
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestStatus(t *testing.T) {
	db := &fakeDB{}
	maint := false
	_, plan := limits.DefaultPlans().For("")
	started := time.UnixMilli(1764000000000)
	s := NewStatus(Info{Version: "0.1.0", Commit: "abc", StartedAt: started, Registration: "open", DefaultPlan: plan}, db, func() bool { return maint })

	r := get(t, s)
	if r.Status != StatusOK || r.Checks["database"].Status != StatusOK || r.StartedAt != started.UnixMilli() ||
		r.Limits.Devices != 3 || r.Limits.BlobBytes != 50<<20 || r.Protocols[0] != "v1" || r.Features.Registration != "open" {
		t.Fatalf("%+v", r)
	}

	// A failing database is degraded, still 200; results are cached.
	db.err = errors.New("down")
	if r := get(t, s); r.Status != StatusOK {
		t.Fatal("cache not used")
	}
	s.checked = time.Time{}
	if r := get(t, s); r.Status != StatusDegraded || r.Checks["database"].Status != "fail" || r.Checks["blob_store"].Status != "fail" {
		t.Fatalf("%+v", r)
	}

	maint = true
	if r := get(t, s); r.Status != StatusMaintenance {
		t.Fatalf("%+v", r)
	}
}

func TestBlobDirCheck(t *testing.T) {
	_, plan := limits.DefaultPlans().For("")
	s := NewStatus(Info{BlobDir: t.TempDir() + "/missing", DefaultPlan: plan}, &fakeDB{}, func() bool { return false })
	if r := get(t, s); r.Checks["blob_store"].Status != "fail" || r.Status != StatusDegraded {
		t.Fatalf("%+v", r)
	}
}
