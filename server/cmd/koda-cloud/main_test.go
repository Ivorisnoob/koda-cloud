package main

import (
	"bytes"
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Ivorisnoob/koda-cloud/server/internal/httpapi"
	"github.com/Ivorisnoob/koda-cloud/server/internal/limits"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
	"github.com/Ivorisnoob/koda-cloud/server/internal/syncstore"
)

func TestVersion(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"version"}, nil, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.HasPrefix(out.String(), "koda-cloud ") {
		t.Fatalf("output %q", out.String())
	}
}

func TestBadConfigRefusesToStart(t *testing.T) {
	var out, errb bytes.Buffer
	code := run(nil, []string{"KODA_CLOUD_LISTNE=:1"}, &out, &errb)
	if code != 2 || !strings.Contains(errb.String(), "unknown key") {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
}

func TestBadJanitorIntervalRefusesToStart(t *testing.T) {
	for _, v := range []string{"30s", "25h", "10"} {
		var out, errb bytes.Buffer
		code := run(nil, []string{"KODA_CLOUD_JANITOR_INTERVAL=" + v}, &out, &errb)
		msg := strings.ToLower(errb.String())
		if code != 2 || !strings.Contains(msg, "janitor_interval") {
			t.Errorf("%s: exit %d: %s", v, code, errb.String())
		}
	}
}

func TestIdleGate(t *testing.T) {
	var act httpapi.Activity
	g := idleGate{activity: &act}
	if _, due := g.due(); due {
		t.Fatal("due before any request")
	}
	h := httpapi.New(httpapi.Deps{Activity: &act})
	get := func(path string) {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", path, nil))
	}
	get("/ping")
	if _, due := g.due(); due {
		t.Fatal("/ping made the janitor due")
	}
	get("/v1/nothing")
	n, due := g.due()
	if !due {
		t.Fatal("not due after a request")
	}
	// A request during the run makes the next run due too.
	get("/v1/nothing")
	g.ran(n)
	n, due = g.due()
	if !due {
		t.Fatal("request during the run was lost")
	}
	g.ran(n)
	if _, due := g.due(); due {
		t.Fatal("due again without a request")
	}
	// A failed run is not recorded, so it is retried.
	get("/v1/nothing")
	g.due()
	if _, due := g.due(); !due {
		t.Fatal("failed run not retried")
	}
}

func TestCompactionDeadline(t *testing.T) {
	for in, want := range map[time.Duration]time.Duration{
		time.Minute:      30 * time.Second,
		10 * time.Minute: 5 * time.Minute,
		6 * time.Hour:    5 * time.Minute,
		24 * time.Hour:   5 * time.Minute,
	} {
		if got := compactionDeadline(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestCleanDatabase(t *testing.T) {
	ctx := context.Background()
	db, err := store.OpenSQLite(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if !cleanDatabase(ctx, db, syncstore.New(db, limits.DefaultPlans()), time.Now(), time.Minute) {
		t.Fatal("clean failed")
	}
}

func TestUnknownCommand(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"frobnicate"}, nil, &out, &errb); code != 2 {
		t.Fatalf("exit %d", code)
	}
}

func TestRegistrationCode(t *testing.T) {
	var out, errb bytes.Buffer
	env := []string{"KODA_CLOUD_DATA_DIR=" + t.TempDir()}
	if code := run([]string{"registration-code", "--valid", "1h"}, env, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if c := strings.TrimSpace(out.String()); len(c) != 24 {
		t.Fatalf("code %q", c)
	}
}
