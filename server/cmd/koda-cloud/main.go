// Command koda-cloud runs the Koda Cloud server.
//
//	koda-cloud [--config file] [serve]
//	koda-cloud [--config file] registration-code [--valid 168h]
//	koda-cloud version
//
// Configuration comes from the YAML file and KODA_CLOUD_* environment
// variables (docs/server.md section 4).
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base32"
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

	"github.com/Ivorisnoob/koda-cloud/server/internal/auth"
	"github.com/Ivorisnoob/koda-cloud/server/internal/config"
	"github.com/Ivorisnoob/koda-cloud/server/internal/health"
	"github.com/Ivorisnoob/koda-cloud/server/internal/httpapi"
	"github.com/Ivorisnoob/koda-cloud/server/internal/limits"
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
	janitorInterval   = 10 * time.Minute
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
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", cmd)
		return 2
	}
}

func openStore(ctx context.Context, cfg *config.Config) (*store.DB, error) {
	if cfg.DatabaseURL != "" {
		return store.OpenPostgres(ctx, cfg.DatabaseURL)
	}
	return store.OpenSQLite(ctx, cfg.DataDir)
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
	authn := auth.New(db, key, cfg.Origin, nil)
	lim, err := limits.NewSet(cfg.RateLimits)
	if err != nil {
		return err
	}

	var shutting httpapi.ShuttingDown
	maintenance := func() bool { return cfg.Maintenance || shutting.Get() }
	_, defaultPlan := cfg.Plans.For("")
	status := health.NewStatus(health.Info{
		Version: version, Commit: buildCommit(), StartedAt: started,
		Registration: cfg.Registration, DefaultPlan: defaultPlan, BlobDir: cfg.BlobDir,
	}, db, maintenance)

	syncLog := syncstore.New(db, cfg.Plans.Plans)
	handler := httpapi.New(httpapi.Deps{
		DB: db, Auth: authn, Limits: lim, Plans: cfg.Plans.Plans, Status: status, Sync: syncLog,
		TrustedProxies: cfg.Proxies, Registration: cfg.Registration, HSTS: cfg.BehindTLS(),
		Maintenance: maintenance,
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

	go janitor(ctx, db, lim, syncLog)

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

	// Stop accepting, report maintenance to anything still asking, and
	// give in-flight requests the grace period. Live connections (a later
	// milestone) get bye{maintenance} here.
	slog.Info("shutting down")
	shutting.Set()
	sctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		slog.Warn("shutdown incomplete", "error", err.Error())
	}
	slog.Info("stopped")
	return nil
}

// janitor deletes expired sessions, used challenges and pairing mailboxes,
// compacts the sync log, and drops idle
// rate-limit buckets.
func janitor(ctx context.Context, db *store.DB, lim *limits.Set, syncLog *syncstore.Service) {
	t := time.NewTicker(janitorInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			lim.Sweep(now)
			cctx, cancel := context.WithTimeout(ctx, time.Minute)
			s, c, err := db.DeleteExpired(cctx, now.UnixMilli())
			var m, g int64
			if err == nil {
				m, err = db.DeleteExpiredMailboxes(cctx, now.UnixMilli())
			}
			if err == nil {
				g, err = db.DeleteExpiredRecoveryGrants(cctx, now.UnixMilli())
			}
			cancel()
			if err != nil {
				slog.Warn("janitor", "error", err.Error())
				continue
			}
			slog.Debug("janitor", "sessions", s, "challenges", c, "mailboxes", m, "recovery_grants", g)
			// Compaction takes as long as it takes, under its own deadline.
			cctx, cancel = context.WithTimeout(ctx, janitorInterval/2)
			comp, err := syncLog.CompactAll(cctx, now)
			cancel()
			if err != nil {
				slog.Warn("compaction", "error", err.Error())
				continue
			}
			slog.Debug("compaction", "ops", comp.Ops, "snapshots", comp.Snapshots, "bytes", comp.Bytes)
		}
	}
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
	db, err := openStore(ctx, cfg)
	if err != nil {
		fmt.Fprintln(stderr, "database:", err)
		return 1
	}
	defer db.Close()
	raw := make([]byte, 15)
	rand.Read(raw)
	code := base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding).EncodeToString(raw)
	h := sha256.Sum256([]byte(code))
	now := time.Now()
	if err := db.CreateRegistrationCode(ctx, h[:], now.UnixMilli(), now.Add(*valid).UnixMilli()); err != nil {
		fmt.Fprintln(stderr, "database:", err)
		return 1
	}
	fmt.Fprintln(stdout, code)
	return 0
}
