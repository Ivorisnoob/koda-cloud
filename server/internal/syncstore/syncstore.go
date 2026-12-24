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
	"time"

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
	"video_progress", "search_history", "profile", "settings", "inbox",
	"own_playlists", "keep_offline", "friends",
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
		// A device over its plan's device limit keeps reading but cannot
		// write (CLAUDE.md invariant 11).
		Allow: s.allowWrite,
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
	if err := s.db.Ack(ctx, accountID, deviceID, heads, nowMs); err != nil {
		return mapErr(err)
	}
	// An acknowledgement may be the last one an op was waiting for.
	_, err := s.Compact(ctx, accountID, time.UnixMilli(nowMs))
	return err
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

// Snapshot limits (spec/v1/sync.md, "Snapshots").
const (
	MaxSnapshotParts = 64
	PartSize         = 1 << 20
	MaxSnapshot      = MaxSnapshotParts * PartSize
	// SnapshotLife is how long a started snapshot waits for its parts.
	SnapshotLife = time.Hour
	// MaxSnapshotHeads bounds the feeds one snapshot names: one per device
	// the largest plan could have had, with room.
	MaxSnapshotHeads = 1000
)

const dayMs = 24 * 60 * 60 * 1000

// snapshotFits lets a snapshot take an account up to twice its sync
// storage, so an account that is full can still snapshot, and compaction
// can then drop the ops the snapshot covers.
func (s *Service) snapshotFits(plan string, used, size int64) error {
	if _, p := s.plans.For(plan); used+size > 2*p.SyncBytes() {
		return apierr.Limited("sync_bytes")
	}
	return nil
}

func (s *Service) allowWrite(plan string, position int) error {
	if _, p := s.plans.For(plan); limits.ReadOnly(position, p) {
		return apierr.Limited("devices")
	}
	return nil
}

// CreateSnapshot starts a snapshot.
func (s *Service) CreateSnapshot(ctx context.Context, accountID, deviceID ids.ID, sessionHash []byte, collection string, epoch uint64, heads []store.FeedHead, size uint64, parts uint32, now time.Time) (ids.ID, time.Time, error) {
	if !ValidCollection(collection) {
		return ids.ID{}, time.Time{}, apierr.New(apierr.Malformed, "collection")
	}
	if size == 0 || size > MaxSnapshot || parts == 0 || parts > MaxSnapshotParts ||
		size > uint64(parts)*PartSize || size < uint64(parts) {
		return ids.ID{}, time.Time{}, apierr.New(apierr.Malformed, "snapshot size")
	}
	if len(heads) > MaxSnapshotHeads {
		return ids.ID{}, time.Time{}, apierr.New(apierr.Malformed, "heads")
	}
	expires := now.Add(SnapshotLife)
	id, err := s.db.CreateSnapshot(ctx, store.NewSnapshot{
		AccountID: accountID, DeviceID: deviceID, SessionHash: sessionHash, Collection: collection,
		Epoch: epoch, Size: int64(size), Parts: int(parts), Heads: heads,
		NowMs: now.UnixMilli(), ExpiresMs: expires.UnixMilli(), Allow: s.allowWrite, Fits: s.snapshotFits,
	})
	if errors.Is(err, store.ErrNoFeed) {
		return ids.ID{}, time.Time{}, apierr.New(apierr.Malformed, "snapshot head")
	}
	if err != nil {
		return ids.ID{}, time.Time{}, mapErr(err)
	}
	return id, expires, nil
}

// PutPart stores part n of a snapshot. When the snapshot completes, the
// account is compacted.
func (s *Service) PutPart(ctx context.Context, accountID, deviceID ids.ID, sessionHash []byte, snapshotID ids.ID, n uint32, data []byte, now time.Time) (bool, error) {
	if len(data) == 0 || len(data) > PartSize {
		return false, apierr.New(apierr.Malformed, "part size")
	}
	if n == 0 || n > MaxSnapshotParts {
		return false, apierr.New(apierr.NotFound, "part")
	}
	complete, err := s.db.PutSnapshotPart(ctx, store.SnapshotPart{
		AccountID: accountID, DeviceID: deviceID, SessionHash: sessionHash, SnapshotID: snapshotID,
		N: int(n), Data: data, NowMs: now.UnixMilli(), Fits: s.snapshotFits,
	})
	switch {
	case errors.Is(err, store.ErrNotFound):
		return false, apierr.New(apierr.NotFound, "snapshot")
	case errors.Is(err, store.ErrSnapshotSize):
		return false, apierr.New(apierr.Malformed, "snapshot parts do not add up")
	case err != nil:
		return false, mapErr(err)
	}
	if complete {
		if _, err := s.Compact(ctx, accountID, now); err != nil {
			return true, err
		}
	}
	return complete, nil
}

// Snapshots lists complete snapshots, newest first.
func (s *Service) Snapshots(ctx context.Context, accountID ids.ID, collection string) ([]store.Snapshot, error) {
	if collection != "" && !ValidCollection(collection) {
		return nil, apierr.New(apierr.Malformed, "collection")
	}
	return s.db.Snapshots(ctx, accountID, collection)
}

// Part returns part n of a complete snapshot.
func (s *Service) Part(ctx context.Context, accountID, snapshotID ids.ID, n uint32) ([]byte, error) {
	if n == 0 || n > MaxSnapshotParts {
		return nil, apierr.New(apierr.NotFound, "part")
	}
	b, err := s.db.SnapshotPartData(ctx, accountID, snapshotID, int(n))
	if errors.Is(err, store.ErrNotFound) {
		return nil, apierr.New(apierr.NotFound, "snapshot")
	}
	return b, err
}

// Compact compacts one account under its current plan.
func (s *Service) Compact(ctx context.Context, accountID ids.ID, now time.Time) (store.Compaction, error) {
	acct, err := s.db.Account(ctx, accountID)
	if err != nil {
		return store.Compaction{}, err
	}
	_, p := s.plans.For(acct.Plan)
	nowMs := now.UnixMilli()
	return s.db.Compact(ctx, accountID, nowMs, nowMs-int64(p.RestoreDays)*dayMs, p.SyncBytes())
}

// CompactAll compacts every account, a page at a time. It stops at the
// first error, for the janitor to report and retry on its next run.
func (s *Service) CompactAll(ctx context.Context, now time.Time) (store.Compaction, error) {
	var total store.Compaction
	var after ids.ID
	for {
		page, err := s.db.AccountIDs(ctx, after, 500)
		if err != nil {
			return total, err
		}
		for _, id := range page {
			c, err := s.Compact(ctx, id, now)
			if err != nil {
				return total, err
			}
			total.Ops += c.Ops
			total.Snapshots += c.Snapshots
			total.Bytes += c.Bytes
		}
		if len(page) < 500 {
			return total, nil
		}
		after = page[len(page)-1]
	}
}
