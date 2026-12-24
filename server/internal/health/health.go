// Package health serves GET /ping and GET /v1/status (docs/server.md
// section 6).
//
// /ping touches no storage and takes no lock: it is what uptime monitors and
// keep-alive pings call, every few minutes, forever. /v1/status reports the
// server's public facts and the result of its checks for a status page; it
// says nothing about accounts or how many there are.
package health

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/Ivorisnoob/koda-cloud/server/internal/limits"
)

// Ping answers 200 "pong". HEAD gets the headers only.
func Ping(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Length", "4")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		w.Write([]byte("pong"))
	}
}

// Status values.
const (
	StatusOK          = "ok"
	StatusDegraded    = "degraded"
	StatusMaintenance = "maintenance"
)

// checkTTL is how long a check result is reused, so a status page polling
// often costs one database round trip per interval at most.
const checkTTL = 5 * time.Second

// checkTimeout bounds one check.
const checkTimeout = 2 * time.Second

// Pinger is the database check.
type Pinger interface {
	Ping(ctx context.Context) error
}

// Info is the static part of the status.
type Info struct {
	Version      string
	Commit       string
	StartedAt    time.Time
	Registration string
	DefaultPlan  limits.Plan
	// Collections are the sync collections the server accepts, so an app
	// writes a newer one only to a server that takes it.
	Collections []string
	BlobDir     string
}

// Check is one check's result.
type Check struct {
	Status string `json:"status"`
}

// Limits is the default plan's limits, named as GET /v1/account names them.
type Limits struct {
	Devices              int   `json:"devices"`
	RestoreDays          int   `json:"restore_days"`
	BlobBytes            int64 `json:"blob_bytes"`
	SyncBytes            int64 `json:"sync_bytes"`
	RoomSize             int   `json:"room_size"`
	OpenRooms            int   `json:"open_rooms"`
	ServerSmartFeatures  bool  `json:"server_smart_features"`
	UploadAlertsChannels int   `json:"upload_alerts_channels"`
	Friends              int   `json:"friends"`
	SharedPlaylists      int   `json:"shared_playlists"`
}

// Features are the optional features and their state.
type Features struct {
	Registration string `json:"registration"`
	// Friends tells apps the server has friends, mail and groups
	// (spec/v1/friends.md).
	Friends bool `json:"friends"`
}

// Report is the /v1/status body.
type Report struct {
	Status      string           `json:"status"`
	Version     string           `json:"version"`
	Commit      string           `json:"commit"`
	Protocols   []string         `json:"protocols"`
	Collections []string         `json:"collections"`
	StartedAt   int64            `json:"started_at"`
	Limits      Limits           `json:"limits"`
	Features    Features         `json:"features"`
	Checks      map[string]Check `json:"checks"`
}

// Protocols are the protocol versions this server speaks.
var Protocols = []string{"v1"}

// Status serves /v1/status.
type Status struct {
	info        Info
	db          Pinger
	maintenance func() bool

	mu       sync.Mutex
	checked  time.Time
	database string
	blob     string
}

// NewStatus returns the status handler. maintenance reports whether the
// server is in maintenance (configured, or shutting down).
func NewStatus(info Info, db Pinger, maintenance func() bool) *Status {
	return &Status{info: info, db: db, maintenance: maintenance}
}

func (s *Status) runChecks(ctx context.Context) (database, blob string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.checked) < checkTTL && s.database != "" {
		return s.database, s.blob
	}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	database = StatusOK
	if err := s.db.Ping(ctx); err != nil {
		database = "fail"
	}
	blob = database // blobs live in the database unless blob_dir is set
	if s.info.BlobDir != "" {
		blob = StatusOK
		if fi, err := os.Stat(s.info.BlobDir); err != nil || !fi.IsDir() {
			blob = "fail"
		}
	}
	s.checked, s.database, s.blob = time.Now(), database, blob
	return database, blob
}

// Report builds the current report.
func (s *Status) Report(ctx context.Context) Report {
	database, blob := s.runChecks(ctx)
	status := StatusOK
	if database != StatusOK || blob != StatusOK {
		status = StatusDegraded
	}
	if s.maintenance() {
		status = StatusMaintenance
	}
	p := s.info.DefaultPlan
	return Report{
		Status:      status,
		Version:     s.info.Version,
		Commit:      s.info.Commit,
		Protocols:   Protocols,
		Collections: s.info.Collections,
		StartedAt:   s.info.StartedAt.UnixMilli(),
		Limits: Limits{
			Devices: p.Devices, RestoreDays: p.RestoreDays, BlobBytes: int64(p.BlobMB) * 1024 * 1024, SyncBytes: p.SyncBytes(),
			RoomSize: p.RoomSize, OpenRooms: p.OpenRooms, ServerSmartFeatures: p.ServerSmartFeatures,
			UploadAlertsChannels: p.UploadAlertsChannels, Friends: p.Friends, SharedPlaylists: p.SharedPlaylists,
		},
		Features: Features{Registration: s.info.Registration, Friends: true},
		Checks:   map[string]Check{"database": {Status: database}, "blob_store": {Status: blob}},
	}
}

// ServeHTTP answers 200 with the report, also when degraded, so a status
// page can show which part is down.
func (s *Status) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := json.Marshal(s.Report(r.Context()))
	if err != nil {
		http.Error(w, "", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		w.Write(body)
	}
}
