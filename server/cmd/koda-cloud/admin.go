package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/Ivorisnoob/koda-cloud/server/internal/admin"
	"github.com/Ivorisnoob/koda-cloud/server/internal/config"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
)

// adminCommand serves the operator's console on a loopback address of this
// computer, against the configured database (docs/server.md section 7).
func adminCommand(cfg *config.Config, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("admin", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:7070", "loopback address to serve the console on")
	server := fs.String("server", "", "the public server's https address, to show its status (e.g. https://cloud.example.org)")
	noOpen := fs.Bool("no-open", false, "print the link without opening a browser")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "admin takes no arguments, only flags")
		return 2
	}
	origin := ""
	if *server != "" {
		o, err := config.Origin(*server)
		if err != nil {
			fmt.Fprintln(stderr, "--server:", err)
			return 2
		}
		origin = o
	}
	ln, err := loopbackListener(*listen)
	if err != nil {
		fmt.Fprintln(stderr, "--listen:", err)
		return 2
	}
	defer ln.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	openCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	db, err := openStore(openCtx, cfg, store.KeepSchema)
	cancel()
	if err != nil {
		fmt.Fprintln(stderr, "database:", err)
		return 1
	}
	defer db.Close()

	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		fmt.Fprintln(stderr, "random:", err)
		return 1
	}
	host := ln.Addr().String()
	handler := admin.New(admin.Deps{
		DB: db, Plans: cfg.Plans.Plans, Registration: cfg.Registration, Token: token, Host: host, Server: origin,
	})
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      time.Minute,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          log.New(quietWriter{}, "", 0),
	}
	link := (&url.URL{Scheme: "http", Host: host, Path: admin.OpenPath, RawQuery: "t=" + hex.EncodeToString(token)}).String()
	fmt.Fprintf(stdout, "Koda Cloud admin (%s database) is running on this computer only.\nOpen: %s\nThe link works until this command stops. Press Ctrl-C to stop.\n", db.Dialect(), link)
	if !*noOpen {
		openBrowser(link)
	}

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(stderr, "admin:", err)
			return 1
		}
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
	return 0
}

// loopbackListener listens on addr, which must be a loopback IP: the console
// is never reachable from another computer.
func loopbackListener(addr string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("%q is not a loopback address such as 127.0.0.1:7070", addr)
	}
	return net.Listen("tcp", addr)
}

// openBrowser asks the desktop to open link; a failure only means the person
// opens the printed link themselves.
func openBrowser(link string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", link)
	case "linux":
		cmd = exec.Command("xdg-open", link)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", link)
	default:
		return
	}
	_ = cmd.Start()
}
