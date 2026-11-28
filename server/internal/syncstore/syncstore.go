// Package syncstore runs the sync log (spec/v1/sync.md): each device's
// append-only feeds of encrypted ops, one per collection, the account-wide
// order other devices pull them in, and the acknowledgements that will let
// covered ops be compacted.
//
// Ops are opaque. The server checks only what it can without reading them:
// the collection name, the feed sequence, the key epoch, sizes, and whether
// the device may push under its account's plan.
package syncstore

import (
	"context"
	"errors"
	"strconv"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/limits"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
)

// Collections are the collections of security.md section 3. A feed exists
// only for one of these, so an account has at most len(Collections) feeds
// per device.
var Collections = []string{
	"history", "likes", "playlists", "subscriptions", "blocklist", "taste",
	"video_progress", "search_history", "profile", "youtube_accounts", "settings",
}

var collectionSet = func() map[string]bool {
	m := map[string]bool{}
	for _, c := range Collections {
		m[c] = true
	}
	return m
}()

// ValidCollection reports whether c names a collection.
func ValidCollection(c string) bool { return collectionSet[c] }

// Limits (protocol.md section 7).
const (
	MaxOpsPerPush = 500
	MaxCiphertext = 64 << 10
	// MaxAcks bounds one acknowledgement: every feed of every device the
	// largest plan allows, with room.
	MaxAcks = 2000
	// PullOps and PullBytes bound one page of a pull.
	PullOps   = 500
	PullBytes = 1 << 20
)

// Service runs the sync log.
type Service struct {
	db    *store.DB
	plans limits.Plans
}

// New returns a service.
func New(db *store.DB, plans limits.Plans) *Service {
	return &Service{db: db, plans: plans}
}

func mapErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrSequence), errors.Is(err, store.ErrConflict):
		return apierr.New(apierr.SequenceConflict, "feed seq")
	case errors.Is(err, store.ErrStaleEpoch):
		return apierr.New(apierr.StaleEpoch, "epoch")
	case errors.Is(err, store.ErrBadCursor):
		return apierr.New(apierr.Malformed, "cursor")
	case errors.Is(err, store.ErrNoFeed):
		return apierr.New(apierr.Malformed, "ack head")
	case errors.Is(err, store.ErrDeviceRemoved):
		return apierr.New(apierr.DeviceRemoved, "pusher")
	case errors.Is(err, store.ErrSessionGone):
		return apierr.New(apierr.SessionExpired, "session ended while queued")
	}
	return err
}

// Push appends the device's ops. Every op is checked for form first, so a
// malformed one is refused before anything is locked.
func (s *Service) Push(ctx context.Context, accountID, deviceID ids.ID, sessionHash []byte, ops []store.NewOp, nowMs int64) ([]store.FeedHead, error) {
	if len(ops) == 0 || len(ops) > MaxOpsPerPush {
		return nil, apierr.New(apierr.Malformed, "op count")
	}
	for _, op := range ops {
		if !ValidCollection(op.Collection) {
			return nil, apierr.New(apierr.Malformed, "collection")
		}
		if op.Seq == 0 {
			return nil, apierr.New(apierr.Malformed, "seq")
		}
		if len(op.Ciphertext) == 0 || len(op.Ciphertext) > MaxCiphertext {
			return nil, apierr.New(apierr.Malformed, "ciphertext size")
		}
	}
	heads, err := s.db.PushOps(ctx, store.Push{
		AccountID: accountID, DeviceID: deviceID, SessionHash: sessionHash, Ops: ops, NowMs: nowMs,
		Allow: func(plan string, position int) error {
			// A device over its plan's device limit keeps reading but
			// cannot write (CLAUDE.md invariant 11).
			if _, p := s.plans.For(plan); limits.ReadOnly(position, p) {
				return apierr.Limited("devices")
			}
			return nil
		},
		Fits: func(plan string, used, added int64) error {
			// Ops stop at the storage limit; reading, acknowledging and
			// everything already stored stay as they are.
			if _, p := s.plans.For(plan); used+added > p.SyncBytes() {
				return apierr.Limited("sync_bytes")
			}
			return nil
		},
	})
	return heads, mapErr(err)
}

// Pull returns other devices' ops after the cursor.
func (s *Service) Pull(ctx context.Context, accountID, reader ids.ID, cursor string) ([]store.PulledOp, string, bool, error) {
	after, ok := ParseCursor(cursor)
	if !ok {
		return nil, "", false, apierr.New(apierr.Malformed, "cursor")
	}
	ops, next, more, err := s.db.PullOps(ctx, accountID, reader, after, PullOps, PullBytes)
	if err != nil {
		return nil, "", false, mapErr(err)
	}
	return ops, FormatCursor(next), more, nil
}

// Ack records the heads the device has applied.
func (s *Service) Ack(ctx context.Context, accountID, deviceID ids.ID, heads []store.FeedHead, nowMs int64) error {
	if len(heads) == 0 || len(heads) > MaxAcks {
		return apierr.New(apierr.Malformed, "ack count")
	}
	for _, h := range heads {
		if !ValidCollection(h.Collection) {
			return apierr.New(apierr.Malformed, "collection")
		}
	}
	return mapErr(s.db.Ack(ctx, accountID, deviceID, heads, nowMs))
}

// A cursor is opaque to clients. In v1 it is the account-wide position of
// the last op the reader has been given, in decimal; the empty cursor is
// the start.

// FormatCursor returns the cursor for position pos.
func FormatCursor(pos int64) string { return strconv.FormatInt(pos, 10) }

// ParseCursor reads a cursor: empty, or a decimal position without sign or
// leading zeros.
func ParseCursor(s string) (int64, bool) {
	if s == "" {
		return 0, true
	}
	if len(s) > 19 || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	return v, err == nil
}
