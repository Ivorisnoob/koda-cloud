package main

import (
	"bytes"
	"strings"
	"testing"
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
