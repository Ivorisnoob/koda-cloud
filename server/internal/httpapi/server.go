// Package httpapi is the server's HTTP API: routes on the standard library
// mux, middleware for request ids, panics, deadlines, body limits, rate
// limits, authentication and security headers, and the stable error format
// of protocol.md section 1.
//
// Requests and responses are protobuf (application/x-protobuf); errors are
// always JSON, as protocol.md section 1 shows them.
package httpapi

import (
	"mime"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/auth"
	"github.com/Ivorisnoob/koda-cloud/server/internal/health"
	"github.com/Ivorisnoob/koda-cloud/server/internal/limits"
	"github.com/Ivorisnoob/koda-cloud/server/internal/live"
	"github.com/Ivorisnoob/koda-cloud/server/internal/pairing"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
	"github.com/Ivorisnoob/koda-cloud/server/internal/syncstore"
)

// ProtobufType is the media type of request and response bodies.
const ProtobufType = "application/x-protobuf"

// Body limits per route (protocol.md section 7: 1 MB at most, smaller where
// the message is small; a letter with a copy for each device is larger).
const (
	maxBodyDefault = 1 << 20
	maxBodyAccount = 80 << 10 // wrapped bundle (64 KB) + genesis (8 KB) + framing
	maxBodyAuth    = 1 << 10
	// Re-sealed recovery bundle (64 KB) + link (8 KB) + up to 1000 key
	// updates of 512 bytes, each with its device id and framing.
	maxBodyChain = 640 << 10
)

// handlerTimeout bounds every handler, inside the server's write timeout.
const handlerTimeout = 25 * time.Second

// maintenanceRetry is the retry hint while in maintenance.
const maintenanceRetry = 60 * time.Second

// Deps is what the API needs.
type Deps struct {
	DB     *store.DB
	Auth   *auth.Authenticator
	Limits *limits.Set
	Plans  limits.Plans
	Status *health.Status
	// Sync runs the sync log; nil makes one over DB and Plans.
	Sync *syncstore.Service
	// Pairing runs the pairing mailboxes; nil makes one over DB.
	Pairing        *pairing.Service
	TrustedProxies []netip.Prefix
	Registration   string
	HSTS           bool
	// Maintenance reports whether the API should answer 503 maintenance.
	Maintenance func() bool
	// Activity, if set, counts the API's requests for the janitor.
	Activity *Activity
	// Live, if set, serves GET /v1/live and hears of pushes, chain links,
	// removals, logouts and deletions.
	Live *live.Hub
	Now  func() time.Time
}

type api struct {
	Deps
}

// New returns the root handler.
func New(d Deps) http.Handler {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Sync == nil {
		d.Sync = syncstore.New(d.DB, d.Plans)
	}
	if d.Pairing == nil {
		d.Pairing = pairing.New(d.DB, d.Now)
	}
	a := &api{Deps: d}
	mux := http.NewServeMux()
	// A path answers 405 for the methods it lacks. /v1/pairing/join gets
	// no fallback of its own: the mux refuses one beside
	// "DELETE /v1/pairing/{id}", and the fallback of /v1/pairing/{id}
	// covers it.
	seen := map[string]bool{"/v1/pairing/join": true}
	route := func(method, path string, h http.Handler) {
		mux.Handle(method+" "+path, h)
		if !seen[path] {
			seen[path] = true
			mux.Handle(path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeError(w, r, apierr.New(apierr.MethodNotAllowed, ""))
			}))
		}
	}

	route("GET", "/v1/status", a.limitIP(limits.IPStatus, d.Status))

	route("POST", "/v1/accounts", a.gate(a.limitIP(limits.IPAccountCreate, a.handle(maxBodyAccount, a.createAccount))))
	route("GET", "/v1/account", a.gate(a.authed(a.handle(0, a.getAccount))))
	route("GET", "/v1/chain", a.gate(a.authed(a.handle(0, a.getChain))))
	route("POST", "/v1/chain", a.gate(a.authed(a.handle(maxBodyChain, a.appendChain))))
	route("GET", "/v1/key-updates", a.gate(a.authed(a.handle(0, a.getKeyUpdates))))
	route("DELETE", "/v1/account", a.gate(a.authed(a.handle(maxBodyAuth, a.deleteAccount))))
	route("POST", "/v1/account/delete-challenge", a.gate(a.authed(a.handle(maxBodyAuth, a.deleteChallenge))))

	// Recovery: a device with no account yet proves the recovery key, then
	// works with the grant it earns.
	route("POST", "/v1/recovery/challenge", a.gate(a.limitIP(limits.IPAuth, a.handle(maxBodyAuth, a.recoveryChallenge))))
	route("POST", "/v1/recovery/bundle", a.gate(a.limitIP(limits.IPAuth, a.limitGlobal(limits.ServerAuth, a.handle(maxBodyAuth, a.recoveryBundle)))))
	route("PUT", "/v1/recovery/bundle", a.gate(a.authed(a.handle(maxBodyAccount, a.replaceRecovery))))
	route("GET", "/v1/recovery/chain", a.gate(a.granted(a.handle(0, a.recoveryChain))))
	route("POST", "/v1/recovery/device", a.gate(a.granted(a.handle(maxBodyChain, a.recoveryDevice))))

	route("POST", "/v1/auth/challenge", a.gate(a.limitIP(limits.IPAuth, a.handle(maxBodyAuth, a.challenge))))
	route("POST", "/v1/auth/session", a.gate(a.limitIP(limits.IPAuth, a.limitGlobal(limits.ServerAuth, a.handle(maxBodyAuth, a.session)))))
	route("POST", "/v1/auth/logout", a.gate(a.authed(a.handle(maxBodyAuth, a.logout))))

	route("GET", "/v1/live", a.gate(a.limitIP(limits.IPRequest, http.HandlerFunc(a.live))))

	route("POST", "/v1/sync/push", a.gate(a.authed(a.limitAccount(limits.AccountPush, a.handle(maxBodyDefault, a.pushOps)))))
	route("GET", "/v1/sync/pull", a.gate(a.authed(a.handle(0, a.pullOps))))
	route("POST", "/v1/sync/ack", a.gate(a.authed(a.handle(maxBodyAck, a.ackOps))))
	route("POST", "/v1/sync/snapshots", a.gate(a.authed(a.limitAccount(limits.AccountPush, a.handle(maxBodySnapshot, a.createSnapshot)))))
	route("GET", "/v1/sync/snapshots", a.gate(a.authed(a.handle(0, a.listSnapshots))))
	route("PUT", "/v1/sync/snapshots/{id}/parts/{n}", a.gate(a.authed(a.limitAccount(limits.AccountPush, a.handle(maxBodyPart, a.putSnapshotPart)))))
	route("GET", "/v1/sync/snapshots/{id}/parts/{n}", a.gate(a.authed(a.handle(0, a.getSnapshotPart))))

	// Friends (spec/v1/friends.md).
	route("PUT", "/v1/card", a.gate(a.authed(a.handle(maxBodyAuth, a.putCard))))
	route("PUT", "/v1/username", a.gate(a.authed(a.limitAccount(limits.AccountUsernameChange, a.handle(maxBodyAuth, a.setUsername)))))
	route("DELETE", "/v1/username", a.gate(a.authed(a.handle(0, a.deleteUsername))))
	route("POST", "/v1/usernames/lookup", a.gate(a.authed(a.limitIP(limits.IPUsernameLookup, a.limitAccount(limits.AccountUsernameLookup, a.handle(maxBodyAuth, a.lookupUsername))))))
	route("POST", "/v1/invites", a.gate(a.authed(a.limitAccount(limits.AccountInvite, a.handle(maxBodyAuth, a.createInvite)))))
	route("GET", "/v1/invites/{id}", a.gate(a.authed(a.limitIP(limits.IPInviteLookup, a.handle(0, a.getInvite)))))
	route("DELETE", "/v1/invites/{id}", a.gate(a.authed(a.handle(0, a.deleteInvite))))
	route("POST", "/v1/friend-requests", a.gate(a.authed(a.limitAccount(limits.AccountFriendRequest, a.handle(maxBodySealed, a.requestFriend)))))
	route("POST", "/v1/friend-requests/{id}/accept", a.gate(a.authed(a.handle(maxBodySealed, a.acceptFriend))))
	route("DELETE", "/v1/friend-requests/{id}", a.gate(a.authed(a.handle(0, a.dropFriendRequest))))
	route("GET", "/v1/friends", a.gate(a.authed(a.handle(0, a.getFriends))))
	route("DELETE", "/v1/friends/{account_id}", a.gate(a.authed(a.handle(0, a.deleteFriend))))
	route("PUT", "/v1/friends/{account_id}/hello", a.gate(a.authed(a.handle(maxBodySealed, a.putHello))))
	route("GET", "/v1/friends/{account_id}/chain", a.gate(a.authed(a.handle(0, a.getFriendChain))))
	route("DELETE", "/v1/blocks/{account_id}", a.gate(a.authed(a.handle(0, a.deleteBlock))))
	route("POST", "/v1/letters", a.gate(a.authed(a.limitAccount(limits.AccountLetter, a.handle(maxBodyLetter, a.sendLetter)))))
	route("GET", "/v1/mail", a.gate(a.authed(a.handle(0, a.getMail))))
	route("POST", "/v1/mail/ack", a.gate(a.authed(a.handle(maxBodyAuth, a.ackMail))))
	route("POST", "/v1/mls/key-packages", a.gate(a.authed(a.handle(maxBodyKeyPackages, a.putKeyPackages))))
	route("POST", "/v1/mls/key-packages/claim", a.gate(a.authed(a.handle(maxBodyClaim, a.claimKeyPackages))))
	route("POST", "/v1/mls/groups", a.gate(a.authed(a.handle(maxBodyAuth, a.createGroup))))
	route("DELETE", "/v1/mls/groups/{id}", a.gate(a.authed(a.handle(0, a.endGroup))))
	route("POST", "/v1/mls/groups/{id}/commit", a.gate(a.authed(a.handle(maxBodyCommit, a.commitGroup))))
	route("POST", "/v1/mls/groups/{id}/messages", a.gate(a.authed(a.handle(maxBodyGroupMessage, a.sendGroupMessage))))
	route("PUT", "/v1/mls/groups/{id}/owner", a.gate(a.authed(a.handle(maxBodyAuth, a.setGroupOwner))))
	route("DELETE", "/v1/mls/groups/{id}/members/me", a.gate(a.authed(a.handle(0, a.leaveGroup))))

	// Pairing has no session: the new device has no account yet. Each
	// mailbox call carries its participant token instead.
	route("POST", "/v1/pairing", a.gate(a.limitIP(limits.IPPairing, a.limitGlobal(limits.ServerPairingOpen, a.handle(maxBodyAuth, a.openPairing)))))
	route("POST", "/v1/pairing/join", a.gate(a.limitIP(limits.IPPairing, a.limitIP(limits.IPPairingJoin, a.handle(maxBodyAuth, a.joinPairing)))))
	route("PUT", "/v1/pairing/{id}/messages", a.gate(a.limitIP(limits.IPPairing, a.limitMailbox(a.handle(maxBodyPairingMessage, a.postPairingMessage)))))
	route("GET", "/v1/pairing/{id}/messages", a.gate(a.limitIP(limits.IPPairing, a.handle(0, a.getPairingMessages))))
	route("DELETE", "/v1/pairing/{id}", a.gate(a.limitIP(limits.IPPairing, a.handle(0, a.closePairing))))

	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, apierr.New(apierr.NotFound, ""))
	}))

	apiHandler := securityHeaders(d.HSTS, observe(handlerTimeout, mux))
	ping := securityHeaders(d.HSTS, http.HandlerFunc(health.Ping))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// /ping bypasses logging, rate limits and storage entirely.
		if r.URL.Path == "/ping" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			ping.ServeHTTP(w, r)
			return
		}
		d.Activity.add()
		apiHandler.ServeHTTP(w, r)
	})
}

// gate answers 503 maintenance while the server is in maintenance.
func (a *api) gate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.Maintenance != nil && a.Maintenance() {
			writeError(w, r, &apierr.Error{Code: apierr.Maintenance, RetryAfter: maintenanceRetry})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *api) limitIP(name string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := ipKey(clientIP(r, a.TrustedProxies))
		if ok, wait := a.Limits.Allow(name, key, a.Now()); !ok {
			writeError(w, r, apierr.RateLimit(wait))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *api) limitGlobal(name string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ok, wait := a.Limits.Allow(name, "", a.Now()); !ok {
			writeError(w, r, apierr.RateLimit(wait))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// authed applies the per-address limit, requires a session, then applies the
// per-device rate limit.
func (a *api) authed(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ok, wait := a.Limits.Allow(limits.IPRequest, ipKey(clientIP(r, a.TrustedProxies)), a.Now()); !ok {
			writeError(w, r, apierr.RateLimit(wait))
			return
		}
		s, err := a.Auth.Authenticate(r.Context(), r.Header.Get("Authorization"))
		if err != nil {
			writeError(w, r, err)
			return
		}
		if ok, wait := a.Limits.Allow(limits.Device, s.DeviceID.String(), a.Now()); !ok {
			writeError(w, r, apierr.RateLimit(wait))
			return
		}
		next.ServeHTTP(w, r.WithContext(withSession(r.Context(), s)))
	})
}

// handlerFunc is a handler that reads a body (when maxBody > 0) and returns
// a response message, a status, or an error.
type handlerFunc func(r *http.Request, body []byte) (proto.Message, int, error)

// handle reads the body within maxBody, checks its type, calls fn and writes
// the protobuf response.
func (a *api) handle(maxBody int64, fn handlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		if maxBody > 0 {
			b, err := readBody(w, r, maxBody)
			if err != nil {
				writeError(w, r, err)
				return
			}
			if len(b) > 0 {
				ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
				if err != nil || !strings.EqualFold(ct, ProtobufType) {
					writeError(w, r, apierr.New(apierr.Malformed, "content type"))
					return
				}
			}
			body = b
		}
		msg, status, err := fn(r, body)
		if err != nil {
			writeError(w, r, err)
			return
		}
		if msg == nil {
			w.WriteHeader(status)
			return
		}
		out, err := proto.Marshal(msg)
		if err != nil {
			writeError(w, r, err)
			return
		}
		w.Header().Set("Content-Type", ProtobufType)
		w.WriteHeader(status)
		w.Write(out)
	})
}

// Activity counts the requests the API has taken, every route but /ping,
// so the janitor can tell whether any came in since its last database run
// and leave an idle server's database asleep. It keeps nothing about the
// requests but their number. A nil Activity counts nothing.
type Activity struct{ n atomic.Uint64 }

func (a *Activity) add() {
	if a != nil {
		a.n.Add(1)
	}
}

// Count returns the number of requests so far.
func (a *Activity) Count() uint64 {
	if a == nil {
		return 0
	}
	return a.n.Load()
}

// ShuttingDown is a maintenance flag the server sets while draining.
type ShuttingDown struct{ v atomic.Bool }

// Set marks the server as shutting down.
func (s *ShuttingDown) Set() { s.v.Store(true) }

// Get reports whether the server is shutting down.
func (s *ShuttingDown) Get() bool { return s.v.Load() }
