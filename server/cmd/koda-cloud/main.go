// Command koda-cloud runs the Koda Cloud server.
//
//	koda-cloud [--config file] [serve]
//	koda-cloud [--config file] registration-code [--valid 168h]
//	koda-cloud [--config file] admin [--listen 127.0.0.1:7070] [--server https://...] [--no-open]
//	koda-cloud version
//
// Configuration comes from the YAML file and KODA_CLOUD_* environment
// variables (docs/server.md section 4).
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/Ivorisnoob/koda-cloud/server/internal/admin"
	"github.com/Ivorisnoob/koda-cloud/server/internal/auth"
	"github.com/Ivorisnoob/koda-cloud/server/internal/config"
	"github.com/Ivorisnoob/koda-cloud/server/internal/health"
	"github.com/Ivorisnoob/koda-cloud/server/internal/httpapi"
	"github.com/Ivorisnoob/koda-cloud/server/internal/limits"
	"github.com/Ivorisnoob/koda-cloud/server/internal/live"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
	"github.com/Ivorisnoob/koda-cloud/server/internal/syncstore"
)

// Set at build time with -ldflags "-X main.version=... -X main.commit=...".
var (
	version = "0.1.0-dev"
	commit  = ""
)

// HTTP server limits (docs/server.md section 8).
const (
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 30 * time.Second
	writeTimeout      = 30 * time.Second
	idleTimeout       = 120 * time.Second
	maxHeaderBytes    = 16 << 10
	shutdownGrace     = 20 * time.Second
)

// Janitor timing (docs/server.md section 3). Its database interval is
// janitor_interval in the configuration.
const (
	// sweepInterval is how often idle rate-limit buckets are dropped. They
	// are in memory, so this keeps its own schedule whatever the database
	// interval is.
	sweepInterval = 10 * time.Minute
	// cleanupTimeout bounds deleting expired rows in one run.
	cleanupTimeout = time.Minute
	// maxCompaction caps one run's compaction, which otherwise gets half the
	// interval; an unfinished run carries on at the next.
	maxCompaction = 5 * time.Minute
)

func main() {
	os.Exit(run(os.Args[1:], os.Environ(), os.Stdout, os.Stderr))
}

func buildCommit() string {
	if commit != "" {
		return commit
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" {
				return s.Value
			}
		}
	}
	return "unknown"
}

func run(args, environ []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("koda-cloud", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to the YAML configuration file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cmd, rest := "serve", fs.Args()
	if len(rest) > 0 {
		cmd, rest = rest[0], rest[1:]
	}
	if cmd == "version" {
		fmt.Fprintf(stdout, "koda-cloud %s (%s), protocols %v\n", version, buildCommit(), health.Protocols)
		return 0
	}

	cfg, err := config.Load(*configPath, environ)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	var level slog.Level
	_ = level.UnmarshalText([]byte(cfg.LogLevel))
	slog.SetDefault(slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: level})))

	switch cmd {
	case "serve":
		if len(rest) != 0 {
			fmt.Fprintln(stderr, "serve takes no arguments")
			return 2
		}
		if err := serve(cfg); err != nil {
			slog.Error("server stopped", "error", err.Error())
			return 1
		}
		return 0
	case "registration-code":
		return registrationCode(cfg, rest, stdout, stderr)
	case "admin":
		return adminCommand(cfg, rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", cmd)
		return 2
	}
}

func openStore(ctx context.Context, cfg *config.Config, opts ...store.Option) (*store.DB, error) {
	if cfg.DatabaseURL != "" {
		return store.OpenPostgres(ctx, cfg.DatabaseURL, opts...)
	}
	return store.OpenSQLite(ctx, cfg.DataDir, opts...)
}

// quietWriter receives the http.Server's own error log. Those lines can
// carry client addresses (TLS handshake errors), so only the fact is kept.
type quietWriter struct{}

func (quietWriter) Write(p []byte) (int, error) {
	slog.Debug("http server error")
	return len(p), nil
}

func serve(cfg *config.Config) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()

	started := time.Now()
	slog.Info("starting", "version", version, "commit", buildCommit(), "config", cfg.Redacted())

	openCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	db, err := openStore(openCtx, cfg)
	cancel()
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer db.Close()

	key, err := db.Secret(ctx, auth.SecretName)
	if err != nil {
		return fmt.Errorf("secret: %w", err)
	}
	authn := auth.New(db, key, cfg.Origin, nil, cfg.Aliases...)
	lim, err := limits.NewSet(cfg.RateLimits)
	if err != nil {
		return err
	}

	var shutting httpapi.ShuttingDown
	var activity httpapi.Activity
	maintenance := func() bool { return cfg.Maintenance || shutting.Get() }
	_, defaultPlan := cfg.Plans.For("")
	status := health.NewStatus(health.Info{
		Version: version, Commit: buildCommit(), StartedAt: started,
		Registration: cfg.Registration, DefaultPlan: defaultPlan, BlobDir: cfg.BlobDir,
		Collections: syncstore.Collections,
	}, db, maintenance)

	syncLog := syncstore.New(db, cfg.Plans.Plans)
	hub := live.New(authn, lim, time.Now)
	db.Watch(hub.Changed)
	if err := hub.UseGroups(ctx, db); err != nil {
		return fmt.Errorf("rooms: %w", err)
	}
	handler := httpapi.New(httpapi.Deps{
		DB: db, Auth: authn, Limits: lim, Plans: cfg.Plans.Plans, Status: status, Sync: syncLog,
		TrustedProxies: cfg.Proxies, Registration: cfg.Registration, HSTS: cfg.BehindTLS(),
		Maintenance: maintenance, Activity: &activity, Live: hub,
	})

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          log.New(quietWriter{}, "", 0),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		BaseContext:       func(net.Listener) context.Context { return context.WithoutCancel(ctx) },
	}

	go janitor(ctx, time.Duration(cfg.JanitorInterval), &activity, db, lim, syncLog)

	errc := make(chan error, 1)
	go func() {
		ln, err := net.Listen("tcp", cfg.Listen)
		if err != nil {
			errc <- err
			return
		}
		slog.Info("listening", "listen", ln.Addr().String(), "tls", cfg.TLS.CertFile != "")
		if cfg.TLS.CertFile != "" {
			errc <- srv.ServeTLS(ln, cfg.TLS.CertFile, cfg.TLS.KeyFile)
		} else {
			errc <- srv.Serve(ln)
		}
	}()

	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
	}

	// Stop accepting, report maintenance to anything still asking, end
	// live connections with bye{maintenance}, and give in-flight requests
	// the grace period.
	slog.Info("shutting down")
	shutting.Set()
	hub.Shutdown()
	sctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		slog.Warn("shutdown incomplete", "error", err.Error())
	}
	hub.Wait(sctx)
	slog.Info("stopped")
	return nil
}

// janitor drops idle rate-limit buckets every sweepInterval, and every
// interval deletes expired sessions, spent challenges, pairing mailboxes,
// recovery grants, and what is old among friends, mail and groups, and
// compacts the sync log.
//
// The database work is skipped while no request has come in since it last
// succeeded, so an idle server leaves its database asleep. That is safe
// because nothing relies on the deletion: every read of those rows checks
// their expiry itself, and compaction also runs for an account when it
// acknowledges or completes a snapshot. Rows that expired while the server
// was idle go at the first run after traffic resumes.
func janitor(ctx context.Context, interval time.Duration, activity *httpapi.Activity, db *store.DB, lim *limits.Set, syncLog *syncstore.Service) {
	sweep := time.NewTicker(sweepInterval)
	defer sweep.Stop()
	t := time.NewTicker(interval)
	defer t.Stop()
	gate := idleGate{activity: activity}
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-sweep.C:
			lim.Sweep(now)
		case now := <-t.C:
			n, due := gate.due()
			if !due {
				slog.Debug("janitor", "skipped", "idle")
				continue
			}
			if cleanDatabase(ctx, db, syncLog, now, compactionDeadline(interval)) {
				gate.ran(n)
			}
		}
	}
}

// idleGate tells the janitor whether the API has taken a request since its
// database work last succeeded. Before the first request nothing is due:
// starting the server already woke the database.
type idleGate struct {
	activity *httpapi.Activity
	seen     uint64
}

// due returns the current request count and whether it moved since the
// last run. The count goes to ran once the run succeeds, so requests that
// arrive during a run make the next one due as well.
func (g *idleGate) due() (uint64, bool) {
	n := g.activity.Count()
	return n, n != g.seen
}

func (g *idleGate) ran(n uint64) { g.seen = n }

// compactionDeadline is half the interval, at most maxCompaction.
func compactionDeadline(interval time.Duration) time.Duration {
	return min(interval/2, maxCompaction)
}

// cleanDatabase deletes expired rows and compacts every account. It
// reports whether all of it succeeded; a failure is retried at the next
// tick whether or not requests came in meanwhile.
func cleanDatabase(ctx context.Context, db *store.DB, syncLog *syncstore.Service, now time.Time, compaction time.Duration) bool {
	cctx, cancel := context.WithTimeout(ctx, cleanupTimeout)
	s, c, err := db.DeleteExpired(cctx, now.UnixMilli())
	var m, g int64
	if err == nil {
		m, err = db.DeleteExpiredMailboxes(cctx, now.UnixMilli())
	}
	if err == nil {
		g, err = db.DeleteExpiredRecoveryGrants(cctx, now.UnixMilli())
	}
	var f store.FriendsCleanup
	if err == nil {
		f, err = db.CleanFriends(cctx, now.UnixMilli())
	}
	cancel()
	if err != nil {
		slog.Warn("janitor", "error", err.Error())
		return false
	}
	slog.Debug("janitor", "sessions", s, "challenges", c, "mailboxes", m, "recovery_grants", g,
		"invites", f.Invites, "usernames", f.Usernames, "requests", f.Requests, "letters", f.Letters,
		"key_packages", f.KeyPackages, "bodies", f.Bodies, "queues", f.Queues, "groups", f.Groups)
	// Compaction takes as long as it takes, under its own deadline.
	cctx, cancel = context.WithTimeout(ctx, compaction)
	comp, err := syncLog.CompactAll(cctx, now)
	cancel()
	if err != nil {
		slog.Warn("compaction", "error", err.Error())
		return false
	}
	slog.Debug("compaction", "ops", comp.Ops, "snapshots", comp.Snapshots, "bytes", comp.Bytes)
	return true
}

// registrationCode creates a one-time code for registration: invite mode
// and prints it. The server keeps only its hash.
func registrationCode(cfg *config.Config, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("registration-code", flag.ContinueOnError)
	fs.SetOutput(stderr)
	valid := fs.Duration("valid", 7*24*time.Hour, "how long the code can be used")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *valid <= 0 || *valid > 365*24*time.Hour {
		fmt.Fprintln(stderr, "--valid must be between 1s and 8760h")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := openStore(ctx, cfg, store.KeepSchema)
	if err != nil {
		fmt.Fprintln(stderr, "database:", err)
		return 1
	}
	defer db.Close()
	code, hash := admin.NewRegistrationCode()
	now := time.Now()
	if err := db.CreateRegistrationCode(ctx, hash, now.UnixMilli(), now.Add(*valid).UnixMilli()); err != nil {
		fmt.Fprintln(stderr, "database:", err)
		return 1
	}
	fmt.Fprintln(stdout, code)
	return 0
}
