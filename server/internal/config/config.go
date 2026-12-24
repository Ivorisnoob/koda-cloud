// Package config loads the server's configuration from a YAML file and from
// KODA_CLOUD_* environment variables, and validates it before the server
// starts (docs/server.md section 4).
//
// Unknown keys are an error, in the file and in the environment, so a typo
// never silently leaves a default in place.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/Ivorisnoob/koda-cloud/server/internal/limits"
)

// EnvPrefix starts every environment key.
const EnvPrefix = "KODA_CLOUD_"

// maxFileSize bounds the configuration file.
const maxFileSize = 1 << 20

// Registration modes.
const (
	RegistrationOpen   = "open"
	RegistrationInvite = "invite"
	RegistrationClosed = "closed"
)

// Janitor intervals (docs/server.md section 3). Below the minimum the
// janitor's database work and compaction of every account would run almost
// back to back; above the maximum, expired rows, unfinished snapshots and
// restore points past their days would stay more than a day after
// traffic.
const (
	DefaultJanitorInterval = 10 * time.Minute
	MinJanitorInterval     = time.Minute
	MaxJanitorInterval     = 24 * time.Hour
)

// Duration is a time.Duration written as a Go duration string ("10m",
// "6h"). A bare number is refused: it has no unit.
type Duration time.Duration

// UnmarshalYAML decodes a duration string.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: must be a duration such as 10m or 6h", n.Line)
	}
	v, err := parseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*d = v
	return nil
}

// MarshalJSON logs the duration as a string.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

func parseDuration(s string) (Duration, error) {
	v, err := time.ParseDuration(s)
	if err != nil {
		// time's errors quote the input; say what is wanted instead.
		return 0, fmt.Errorf("must be a duration such as 10m or 6h")
	}
	return Duration(v), nil
}

// Config is the whole configuration.
type Config struct {
	Listen          string                 `yaml:"listen" json:"listen"`
	PublicURL       string                 `yaml:"public_url" json:"public_url"`
	PublicURLAlias  []string               `yaml:"public_url_aliases" json:"public_url_aliases"`
	DatabaseURL     string                 `yaml:"database_url" json:"database_url"`
	DataDir         string                 `yaml:"data_dir" json:"data_dir"`
	BlobDir         string                 `yaml:"blob_dir" json:"blob_dir"`
	TrustedProxies  []string               `yaml:"trusted_proxies" json:"trusted_proxies"`
	TLS             TLS                    `yaml:"tls" json:"tls"`
	Registration    string                 `yaml:"registration" json:"registration"`
	Metrics         Metrics                `yaml:"metrics" json:"metrics"`
	Maintenance     bool                   `yaml:"maintenance" json:"maintenance"`
	LogLevel        string                 `yaml:"log_level" json:"log_level"`
	JanitorInterval Duration               `yaml:"janitor_interval" json:"janitor_interval"`
	RateLimits      map[string]limits.Rule `yaml:"rate_limits" json:"rate_limits"`
	Plans           Plans                  `yaml:"plans" json:"plans"`

	// Derived by Validate.
	Proxies []netip.Prefix `yaml:"-" json:"-"`
	Origin  string         `yaml:"-" json:"-"`
	// Aliases are the canonical origins of PublicURLAlias, none equal to
	// Origin or to each other.
	Aliases []string `yaml:"-" json:"-"`
}

// TLS is set only when the server terminates TLS itself.
type TLS struct {
	CertFile string `yaml:"cert_file" json:"cert_file"`
	KeyFile  string `yaml:"key_file" json:"key_file"`
}

// Metrics are off unless Listen is set.
type Metrics struct {
	Listen string `yaml:"listen" json:"listen"`
	Token  string `yaml:"token" json:"token"`
}

// Plans wraps limits.Plans for YAML: a mapping with a "default" key naming
// the default plan, and one key per plan.
type Plans struct {
	limits.Plans
	set bool
}

// UnmarshalYAML decodes the plans mapping, rejecting unknown plan keys.
func (p *Plans) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: plans must be a mapping", n.Line)
	}
	out := limits.Plans{ByName: map[string]limits.Plan{}}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Value == "default" {
			if err := v.Decode(&out.Default); err != nil {
				return err
			}
			continue
		}
		if _, dup := out.ByName[k.Value]; dup {
			return fmt.Errorf("line %d: plan %q defined twice", k.Line, k.Value)
		}
		plan, err := decodeStrict(v, limits.PlanFields, limits.NewPlan())
		if err != nil {
			return fmt.Errorf("plans.%s: %w", k.Value, err)
		}
		out.ByName[k.Value] = plan
	}
	p.Plans = out
	p.set = true
	return nil
}

// MarshalJSON lets the effective configuration be logged.
func (p Plans) MarshalJSON() ([]byte, error) {
	m := map[string]any{"default": p.Default}
	for k, v := range p.ByName {
		m[k] = v
	}
	return json.Marshal(m)
}

// decodeStrict decodes a mapping node over v after checking its keys: a
// custom unmarshaler's Node.Decode does not inherit the decoder's
// KnownFields setting, so plans check their own.
func decodeStrict[T any](n *yaml.Node, known []string, v T) (T, error) {
	if n.Kind != yaml.MappingNode {
		return v, fmt.Errorf("line %d: must be a mapping", n.Line)
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i].Value
		if !slices.Contains(known, k) {
			return v, fmt.Errorf("line %d: unknown key %q", n.Content[i].Line, k)
		}
		if seen[k] {
			return v, fmt.Errorf("line %d: key %q repeated", n.Content[i].Line, k)
		}
		seen[k] = true
	}
	err := n.Decode(&v)
	return v, err
}

// Default returns the configuration used when nothing is set.
func Default() *Config {
	return &Config{
		Listen:          "127.0.0.1:8080",
		PublicURL:       "http://localhost:8080",
		DataDir:         "./data",
		Registration:    RegistrationOpen,
		LogLevel:        "info",
		JanitorInterval: Duration(DefaultJanitorInterval),
		Plans:           Plans{Plans: limits.DefaultPlans()},
	}
}

// Load reads the file at path (if path is not empty) over the defaults, then
// the environment over that, then validates.
func Load(path string, environ []string) (*Config, error) {
	c := Default()
	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
		if err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		if len(data) > maxFileSize {
			return nil, fmt.Errorf("config: file larger than %d bytes", maxFileSize)
		}
		if err := c.decodeYAML(data); err != nil {
			return nil, fmt.Errorf("config: %s: %w", path, err)
		}
	}
	if err := c.applyEnv(environ); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return c, nil
}

func (c *Config) decodeYAML(data []byte) error {
	plansBefore := c.Plans
	c.Plans = Plans{}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	// A second document in the file is a mistake, not something to ignore.
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return fmt.Errorf("more than one YAML document")
	}
	// A plans section replaces the built-in plans entirely.
	if !c.Plans.set {
		c.Plans = plansBefore
	}
	return nil
}

// envSetters maps each scalar environment key (without the prefix) to a
// setter.
func (c *Config) envSetters() map[string]func(string) error {
	str := func(p *string) func(string) error {
		return func(v string) error { *p = v; return nil }
	}
	return map[string]func(string) error{
		"LISTEN":       str(&c.Listen),
		"PUBLIC_URL":   str(&c.PublicURL),
		"DATABASE_URL": str(&c.DatabaseURL),
		"DATA_DIR":     str(&c.DataDir),
		"BLOB_DIR":     str(&c.BlobDir),
		"PUBLIC_URL_ALIASES": func(v string) error {
			c.PublicURLAlias = nil
			for _, p := range strings.Split(v, ",") {
				if p = strings.TrimSpace(p); p != "" {
					c.PublicURLAlias = append(c.PublicURLAlias, p)
				}
			}
			return nil
		},
		"TRUSTED_PROXIES": func(v string) error {
			c.TrustedProxies = nil
			for _, p := range strings.Split(v, ",") {
				if p = strings.TrimSpace(p); p != "" {
					c.TrustedProxies = append(c.TrustedProxies, p)
				}
			}
			return nil
		},
		"TLS_CERT_FILE":  str(&c.TLS.CertFile),
		"TLS_KEY_FILE":   str(&c.TLS.KeyFile),
		"REGISTRATION":   str(&c.Registration),
		"METRICS_LISTEN": str(&c.Metrics.Listen),
		"METRICS_TOKEN":  str(&c.Metrics.Token),
		"MAINTENANCE": func(v string) error {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return fmt.Errorf("not a boolean")
			}
			c.Maintenance = b
			return nil
		},
		"LOG_LEVEL": str(&c.LogLevel),
		"JANITOR_INTERVAL": func(v string) error {
			d, err := parseDuration(v)
			if err != nil {
				return err
			}
			c.JanitorInterval = d
			return nil
		},
		"PLANS_DEFAULT": str(&c.Plans.Default),
	}
}

// applyEnv applies KODA_CLOUD_* variables. Plans and rate limits use
// KODA_CLOUD_PLANS_<NAME>_<FIELD> and KODA_CLOUD_RATE_LIMITS_<NAME>_<FIELD>.
func (c *Config) applyEnv(environ []string) error {
	setters := c.envSetters()
	for _, kv := range environ {
		key, val, ok := strings.Cut(kv, "=")
		if !ok || !strings.HasPrefix(key, EnvPrefix) {
			continue
		}
		name := strings.TrimPrefix(key, EnvPrefix)
		if set, ok := setters[name]; ok {
			if err := set(val); err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
			continue
		}
		if rest, ok := strings.CutPrefix(name, "RATE_LIMITS_"); ok {
			if err := c.envRateLimit(rest, val); err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
			continue
		}
		if rest, ok := strings.CutPrefix(name, "PLANS_"); ok {
			if err := c.envPlan(rest, val); err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
			continue
		}
		return fmt.Errorf("%s: unknown key", key)
	}
	return nil
}

func splitField(rest string, fields []string) (string, string, bool) {
	lower := strings.ToLower(rest)
	for _, f := range fields {
		if name, ok := strings.CutSuffix(lower, "_"+f); ok && name != "" {
			return name, f, true
		}
	}
	return "", "", false
}

func (c *Config) envRateLimit(rest, val string) error {
	name, field, ok := splitField(rest, []string{"per_minute", "burst"})
	if !ok {
		return fmt.Errorf("unknown key")
	}
	if _, known := limits.DefaultRules[name]; !known {
		return fmt.Errorf("unknown rate limit %q", name)
	}
	if c.RateLimits == nil {
		c.RateLimits = map[string]limits.Rule{}
	}
	r, ok := c.RateLimits[name]
	if !ok {
		r = limits.DefaultRules[name]
	}
	switch field {
	case "per_minute":
		v, err := strconv.ParseFloat(val, 64)
		if err != nil {
			return fmt.Errorf("not a number")
		}
		r.PerMinute = v
	case "burst":
		v, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("not an integer")
		}
		r.Burst = v
	}
	c.RateLimits[name] = r
	return nil
}

func (c *Config) envPlan(rest, val string) error {
	name, field, ok := splitField(rest, limits.PlanFields)
	if !ok {
		return fmt.Errorf("unknown key")
	}
	if !limits.ValidPlanName(name) {
		return fmt.Errorf("invalid plan name %q", name)
	}
	if c.Plans.ByName == nil {
		c.Plans.ByName = map[string]limits.Plan{}
	} else {
		// Copy before writing: the default plans map may be shared.
		m := make(map[string]limits.Plan, len(c.Plans.ByName))
		for k, v := range c.Plans.ByName {
			m[k] = v
		}
		c.Plans.ByName = m
	}
	p, ok := c.Plans.ByName[name]
	if !ok {
		p = limits.NewPlan()
	}
	if field == "server_smart_features" {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("not a boolean")
		}
		p.ServerSmartFeatures = b
	} else {
		v, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("not an integer")
		}
		switch field {
		case "devices":
			p.Devices = v
		case "restore_days":
			p.RestoreDays = v
		case "blob_mb":
			p.BlobMB = v
		case "sync_mb":
			p.SyncMB = v
		case "room_size":
			p.RoomSize = v
		case "open_rooms":
			p.OpenRooms = v
		case "upload_alerts_channels":
			p.UploadAlertsChannels = v
		case "friends":
			p.Friends = v
		case "shared_playlists":
			p.SharedPlaylists = v
		}
	}
	c.Plans.ByName[name] = p
	return nil
}

// MaxAliases bounds public_url_aliases: each one is another signature check
// on every authentication.
const MaxAliases = 4

// Validate checks every value and fills the derived fields.
func (c *Config) Validate() error {
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	origin, err := Origin(c.PublicURL)
	if err != nil {
		return fmt.Errorf("public_url: %w", err)
	}
	c.Origin = origin
	if len(c.PublicURLAlias) > MaxAliases {
		return fmt.Errorf("public_url_aliases: at most %d", MaxAliases)
	}
	c.Aliases = nil
	seen := map[string]bool{origin: true}
	for _, raw := range c.PublicURLAlias {
		a, err := Origin(raw)
		if err != nil {
			return fmt.Errorf("public_url_aliases: %w", err)
		}
		if seen[a] {
			return fmt.Errorf("public_url_aliases: %s is listed twice or is public_url", a)
		}
		seen[a] = true
		c.Aliases = append(c.Aliases, a)
	}
	if c.DatabaseURL != "" {
		u, err := url.Parse(c.DatabaseURL)
		if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
			return fmt.Errorf("database_url: must be a postgres:// URL or empty")
		}
	}
	if c.DataDir == "" {
		return fmt.Errorf("data_dir: must be set")
	}
	c.Proxies = nil
	for _, p := range c.TrustedProxies {
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			addr, aerr := netip.ParseAddr(p)
			if aerr != nil {
				return fmt.Errorf("trusted_proxies: %q is not an address or CIDR", p)
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		c.Proxies = append(c.Proxies, prefix.Masked())
	}
	if (c.TLS.CertFile == "") != (c.TLS.KeyFile == "") {
		return fmt.Errorf("tls: cert_file and key_file are set together")
	}
	// Plain HTTP beyond the loopback interface is only for a server behind a
	// TLS-terminating proxy, and then the proxy must be named, so clients'
	// traffic is never served in the clear by accident.
	if c.TLS.CertFile == "" && !loopbackListen(c.Listen) {
		if !strings.HasPrefix(c.Origin, "https://") || len(c.Proxies) == 0 {
			return fmt.Errorf("listen: plain HTTP on a non-loopback address needs an https public_url and trusted_proxies naming the TLS proxy (or set tls)")
		}
	}
	switch c.Registration {
	case RegistrationOpen, RegistrationInvite, RegistrationClosed:
	default:
		return fmt.Errorf("registration: must be open, invite or closed")
	}
	if c.Metrics.Listen != "" {
		return fmt.Errorf("metrics: not available in this version; leave metrics.listen empty")
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("log_level: must be debug, info, warn or error")
	}
	if d := time.Duration(c.JanitorInterval); d < MinJanitorInterval || d > MaxJanitorInterval {
		return fmt.Errorf("janitor_interval: must be between 1m and 24h")
	}
	for name, r := range c.RateLimits {
		if _, ok := limits.DefaultRules[name]; !ok {
			return fmt.Errorf("rate_limits: unknown limit %q", name)
		}
		if err := r.Validate(); err != nil {
			return fmt.Errorf("rate_limits.%s: %w", name, err)
		}
	}
	return c.Plans.Validate()
}

// Origin returns the canonical origin of a public URL: lowercase scheme and
// host, the port only when it is not the scheme's default, no trailing
// slash. It is what the server identity in spec/v1/auth.md is computed from.
// https is required except for loopback hosts, which may use http for local
// development.
func Origin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		// url's errors quote the input, which could hold credentials.
		return "", fmt.Errorf("not a valid URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", fmt.Errorf("must be scheme://host[:port] only")
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("must not have a path")
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", fmt.Errorf("must have a host")
	}
	for _, r := range host {
		if r > 0x7e {
			return "", fmt.Errorf("host must be ASCII (use its punycode form)")
		}
	}
	loopback := host == "localhost"
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" {
			return "", fmt.Errorf("host must not have an IPv6 zone")
		}
		// IP literals in one spelling: RFC 5952 for IPv6, dotted quad for
		// IPv4, as every URL library serializes them.
		a = a.Unmap()
		host = a.String()
		loopback = a.IsLoopback()
	}
	switch scheme {
	case "https":
	case "http":
		if !loopback {
			return "", fmt.Errorf("must use https (http is allowed only for localhost)")
		}
	default:
		return "", fmt.Errorf("scheme must be https")
	}
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return "", fmt.Errorf("bad port")
		}
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host, nil
}

// loopbackListen reports whether a listen address binds only loopback.
func loopbackListen(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

// BehindTLS reports whether clients reach the server over TLS, which turns
// on Strict-Transport-Security.
func (c *Config) BehindTLS() bool {
	return strings.HasPrefix(c.Origin, "https://") || c.TLS.CertFile != ""
}

// Redacted returns a copy safe to log: no passwords or tokens.
func (c *Config) Redacted() Config {
	r := *c
	if r.DatabaseURL != "" {
		if u, err := url.Parse(r.DatabaseURL); err == nil {
			if u.User != nil {
				u.User = url.User("redacted")
			}
			u.RawQuery = ""
			r.DatabaseURL = u.String()
		} else {
			r.DatabaseURL = "redacted"
		}
	}
	if r.Metrics.Token != "" {
		r.Metrics.Token = "redacted"
	}
	// Logs carry no IP addresses, not even the operator's own proxies.
	if n := len(r.TrustedProxies); n > 0 {
		r.TrustedProxies = []string{strconv.Itoa(n) + " configured"}
	}
	return r
}
