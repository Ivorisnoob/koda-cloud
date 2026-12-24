package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "koda-cloud.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaults(t *testing.T) {
	c, err := Load("", nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Origin != "http://localhost:8080" || c.Plans.Default != "free" {
		t.Fatalf("%+v", c)
	}
}

func TestShippedExampleLoads(t *testing.T) {
	if _, err := Load(filepath.Join("..", "..", "koda-cloud.example.yaml"), nil); err != nil {
		t.Fatal(err)
	}
}

func TestFullExample(t *testing.T) {
	p := write(t, `
listen: ":9090"
public_url: "https://Cloud.Example.org:443/"
database_url: ""
data_dir: "./data"
blob_dir: ""
trusted_proxies: ["10.0.0.0/8", "192.168.1.1"]
tls:
  cert_file: ""
  key_file: ""
registration: invite
metrics:
  listen: ""
  token: ""
janitor_interval: 2h
rate_limits:
  ip_auth: { per_minute: 10, burst: 5 }
plans:
  default: home
  home:
    devices: 50
    restore_days: 3650
    blob_mb: 10000
    room_size: 50
    open_rooms: 10
    server_smart_features: true
    upload_alerts_channels: 1000
`)
	c, err := Load(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Origin != "https://cloud.example.org" {
		t.Fatalf("origin %q", c.Origin)
	}
	if len(c.Proxies) != 2 || c.Proxies[1].Bits() != 32 {
		t.Fatalf("proxies %v", c.Proxies)
	}
	// This file is older than friends and shared_playlists.
	if _, plan := c.Plans.For(""); plan.Devices != 50 || plan.Friends != 200 || plan.SharedPlaylists != 20 {
		t.Fatalf("plan %+v", plan)
	}
	if _, ok := c.Plans.ByName["free"]; ok {
		t.Fatal("plans section did not replace the built-in plans")
	}
	if !c.BehindTLS() {
		t.Fatal("https origin should mean HSTS")
	}
	if time.Duration(c.JanitorInterval) != 2*time.Hour {
		t.Fatalf("janitor_interval %s", time.Duration(c.JanitorInterval))
	}
}

func TestRejects(t *testing.T) {
	cases := map[string]string{
		"unknown key":          "listne: \":1\"\n",
		"unknown nested key":   "tls:\n  cert: x\n",
		"unknown plan key":     "plans:\n  default: a\n  a:\n    devices: 1\n    devicez: 2\n",
		"missing default plan": "plans:\n  default: b\n  a:\n    devices: 1\n",
		"zero devices":         "plans:\n  default: a\n  a:\n    devices: 0\n",
		"bad registration":     "registration: maybe\n",
		"http public url":      "public_url: \"http://cloud.example.org\"\n",
		"path in public url":   "public_url: \"https://example.org/koda\"\n",
		"userinfo":             "public_url: \"https://u:p@example.org\"\n",
		"bad proxy":            "trusted_proxies: [\"nope\"]\n",
		"half tls":             "tls:\n  cert_file: a\n",
		"metrics on":           "metrics:\n  listen: \":9\"\n",
		"bad database url":     "database_url: \"mysql://x\"\n",
		"unknown rate limit":   "rate_limits:\n  nope: { per_minute: 1, burst: 1 }\n",
		"unknown rate key":     "rate_limits:\n  ip_auth: { per_minute: 1, burst: 1, x: 2 }\n",
		"two documents":        "listen: \":1\"\n---\nlisten: \":2\"\n",
		"bad listen":           "listen: \"nope\"\n",
		"bad log level":        "log_level: loud\n",
		"plaintext everywhere": "listen: \":8080\"\n",
		"tls proxy unnamed":    "listen: \":8080\"\npublic_url: \"https://example.org\"\n",
		"zone in public url":   "public_url: \"http://[fe80::1%25eth0]:8080\"\n",
		"http alias":           "public_url_aliases: [\"http://cloud.example.org\"]\n",
		"alias is public url":  "public_url_aliases: [\"http://localhost:8080\"]\n",
		"alias twice":          "public_url_aliases: [\"https://a.example\", \"https://A.example:443\"]\n",
		"too many aliases":     "public_url_aliases: [\"https://a.example\", \"https://b.example\", \"https://c.example\", \"https://d.example\", \"https://e.example\"]\n",
	}
	for name, body := range cases {
		if _, err := Load(write(t, body), nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEnv(t *testing.T) {
	env := []string{
		"PATH=/bin",
		"KODA_CLOUD_LISTEN=:7000",
		"KODA_CLOUD_PUBLIC_URL=https://k.example.net:8443",
		"KODA_CLOUD_TRUSTED_PROXIES=10.0.0.1, 10.0.0.2",
		"KODA_CLOUD_PUBLIC_URL_ALIASES=https://Other.example.net/, https://third.example",
		"KODA_CLOUD_MAINTENANCE=true",
		"KODA_CLOUD_PLANS_FREE_DEVICES=5",
		"KODA_CLOUD_PLANS_PRO_SERVER_SMART_FEATURES=false",
		"KODA_CLOUD_PLANS_FAMILY_PLAN_RESTORE_DAYS=30",
		"KODA_CLOUD_PLANS_FAMILY_PLAN_DEVICES=8",
		"KODA_CLOUD_RATE_LIMITS_IP_AUTH_BURST=3",
	}
	c, err := Load("", env)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":7000" || c.Origin != "https://k.example.net:8443" || !c.Maintenance || len(c.Proxies) != 2 {
		t.Fatalf("%+v", c)
	}
	if strings.Join(c.Aliases, " ") != "https://other.example.net https://third.example" {
		t.Fatalf("aliases %v", c.Aliases)
	}
	if c.Plans.ByName["free"].Devices != 5 || c.Plans.ByName["pro"].ServerSmartFeatures {
		t.Fatalf("plans %+v", c.Plans.ByName)
	}
	if fp := c.Plans.ByName["family_plan"]; fp.Devices != 8 || fp.RestoreDays != 30 {
		t.Fatalf("family plan %+v", fp)
	}
	if r := c.RateLimits["ip_auth"]; r.Burst != 3 || r.PerMinute != 30 {
		t.Fatalf("rate limit %+v", r)
	}
	// The built-in plans must not have been modified in place.
	c2, _ := Load("", nil)
	if c2.Plans.ByName["free"].Devices != 3 {
		t.Fatal("env override leaked into defaults")
	}
	for _, bad := range []string{
		"KODA_CLOUD_LISTN=:1",
		"KODA_CLOUD_MAINTENANCE=perhaps",
		"KODA_CLOUD_PLANS_FREE_DEVICEZ=1",
		"KODA_CLOUD_PLANS_FREE_DEVICES=many",
		"KODA_CLOUD_RATE_LIMITS_NOPE_BURST=1",
		"KODA_CLOUD_PLANS_DEFAULT=nonexistent",
	} {
		if _, err := Load("", []string{bad}); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
}

func TestJanitorInterval(t *testing.T) {
	c, err := Load("", nil)
	if err != nil {
		t.Fatal(err)
	}
	if time.Duration(c.JanitorInterval) != 10*time.Minute {
		t.Fatalf("default %s", time.Duration(c.JanitorInterval))
	}
	// From the file, and the environment over the file.
	p := write(t, "janitor_interval: 6h\n")
	if c, err = Load(p, nil); err != nil || time.Duration(c.JanitorInterval) != 6*time.Hour {
		t.Fatalf("file: %v %v", c, err)
	}
	if c, err = Load(p, []string{"KODA_CLOUD_JANITOR_INTERVAL=1h30m"}); err != nil || time.Duration(c.JanitorInterval) != 90*time.Minute {
		t.Fatalf("env: %v %v", c, err)
	}
	// The bounds are inclusive.
	for _, v := range []string{"1m", "24h", "60s", "1440m"} {
		if _, err := Load(write(t, "janitor_interval: "+v+"\n"), nil); err != nil {
			t.Errorf("file %s: %v", v, err)
		}
		if _, err := Load("", []string{"KODA_CLOUD_JANITOR_INTERVAL=" + v}); err != nil {
			t.Errorf("env %s: %v", v, err)
		}
	}
	for _, v := range []string{"59s", "24h0m1s", "0", "-10m", "10", "ten minutes", ""} {
		if _, err := Load(write(t, "janitor_interval: \""+v+"\"\n"), nil); err == nil {
			t.Errorf("file %q accepted", v)
		}
		if _, err := Load("", []string{"KODA_CLOUD_JANITOR_INTERVAL=" + v}); err == nil {
			t.Errorf("env %q accepted", v)
		}
	}
	for _, body := range []string{"janitor_interval: 600\n", "janitor_interval: [10m]\n", "janitor_interval: { m: 10 }\n"} {
		if _, err := Load(write(t, body), nil); err == nil {
			t.Errorf("%q accepted", body)
		}
	}
	// The effective configuration logs it as a duration string.
	b, _ := json.Marshal(c.Redacted())
	if !strings.Contains(string(b), `"janitor_interval":"1h30m0s"`) {
		t.Fatalf("logged config %s", b)
	}
}

func TestOrigin(t *testing.T) {
	good := map[string]string{
		"https://example.org":            "https://example.org",
		"https://EXAMPLE.org/":           "https://example.org",
		"https://example.org:443":        "https://example.org",
		"https://example.org:8443":       "https://example.org:8443",
		"http://localhost:8080":          "http://localhost:8080",
		"http://127.0.0.1":               "http://127.0.0.1",
		"http://[::1]:8080":              "http://[::1]:8080",
		"https://[2001:db8::1]:443":      "https://[2001:db8::1]",
		"https://[2001:DB8:0:0:0:0:0:1]": "https://[2001:db8::1]",
		"http://[0:0:0:0:0:0:0:1]:8080":  "http://[::1]:8080",
	}
	for in, want := range good {
		got, err := Origin(in)
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "example.org", "ftp://example.org", "https://example.org:0", "https://example.org:08443", "https://ex\u00e4mple.org", "https://example.org?x=1"} {
		if _, err := Origin(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRedacted(t *testing.T) {
	c, err := Load("", []string{"KODA_CLOUD_DATABASE_URL=postgres://user:hunter2@db/koda?sslmode=require&password=x"})
	if err != nil {
		t.Fatal(err)
	}
	c.Metrics.Token = "secret-token"
	b, _ := json.Marshal(c.Redacted())
	for _, s := range []string{"hunter2", "secret-token", "password=x"} {
		if strings.Contains(string(b), s) {
			t.Fatalf("redacted config contains %q: %s", s, b)
		}
	}
}

func FuzzLoadYAML(f *testing.F) {
	f.Add("listen: \":1\"\nplans:\n  default: a\n  a:\n    devices: 1\n")
	f.Add("plans: [1, 2]\n")
	f.Add("janitor_interval: 6h\n")
	f.Fuzz(func(t *testing.T, body string) {
		c := Default()
		if err := c.decodeYAML([]byte(body)); err != nil {
			return
		}
		_ = c.Validate()
	})
}

func FuzzEnv(f *testing.F) {
	f.Add("KODA_CLOUD_PLANS_FREE_DEVICES=5")
	f.Add("KODA_CLOUD_RATE_LIMITS_IP_AUTH_PER_MINUTE=1.5")
	f.Add("KODA_CLOUD_JANITOR_INTERVAL=6h")
	f.Fuzz(func(t *testing.T, kv string) {
		c := Default()
		if err := c.applyEnv([]string{kv}); err != nil {
			return
		}
		_ = c.Validate()
	})
}
