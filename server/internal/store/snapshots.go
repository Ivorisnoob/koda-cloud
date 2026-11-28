package store

import (
	"bytes"
	"context"
	"errors"
	"sort"

	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
)

// ErrSnapshotSize: a snapshot's parts do not add up to its declared size.
var ErrSnapshotSize = errors.New("store: snapshot parts do not match its size")

// NewSnapshot is a snapshot being started.
type NewSnapshot struct {
	AccountID   ids.ID
	DeviceID    ids.ID
	SessionHash []byte
	Collection  string
	Epoch       uint64
	Size        int64
	Parts       int
	// Heads are the feeds of Collection the snapshot covers, with the seq
	// it covers each up to. Each must name a feed of the account at or
	// below its head.
	Heads     []FeedHead
	NowMs     int64
	ExpiresMs int64
	Allow     func(plan string, position int) error
	// Fits decides whether the account may take on size more bytes.
	Fits func(plan string, used, size int64) error
}

// SnapshotPart is one part being uploaded.
type SnapshotPart struct {
	AccountID   ids.ID
	DeviceID    ids.ID
	SessionHash []byte
	SnapshotID  ids.ID
	N           int
	Data        []byte
	NowMs       int64
	Fits        func(plan string, used, size int64) error
}

// Snapshot is a complete snapshot as devices read it.
type Snapshot struct {
	ID          ids.ID
	DeviceID    ids.ID
	Collection  string
	Epoch       uint64
	Size        int64
	Parts       int
	CreatedMs   int64
	CompletedMs int64
	Heads       []FeedHead
}

// Compaction is what one compaction pass removed.
type Compaction struct {
	Ops       int64
	Snapshots int64
	Bytes     int64
}

// newer orders complete snapshots: by completion time, then creation time,
// then id, so two finished in one millisecond still have one order.
func newer(a, b snapshotRow) bool {
	if a.CompletedMs != b.CompletedMs {
		return a.CompletedMs > b.CompletedMs
	}
	if a.CreatedMs != b.CreatedMs {
		return a.CreatedMs > b.CreatedMs
	}
	return string(a.ID) > string(b.ID)
}

type snapshotRow struct {
	ID          []byte
	DeviceID    []byte
	Collection  string
	Epoch       int64
	Size        int64
	Parts       int64
	PartsDone   int64
	BytesDone   int64
	CreatedMs   int64
	ExpiresMs   int64
	CompletedMs int64
	Complete    bool
}

type headRow struct {
	FeedDeviceID []byte
	Seq          int64
}

type feedRow struct {
	DeviceID   []byte
	Collection string
	HeadSeq    int64
}

type accountAckRow struct {
	DeviceID     []byte
	FeedDeviceID []byte
	Collection   string
	Seq          int64
}

// lockForWrite locks the account and runs the checks every sync write
// shares: the session and device still hold, and the device may write.
func lockForWrite(ctx context.Context, q queries, accountID, deviceID ids.ID, sessionHash []byte, nowMs int64, allow func(string, int) error) (accountRow, error) {
	ar, err := q.getAccount(ctx, accountID[:], true)
	if err != nil {
		return ar, err
	}
	if err := checkSubmitter(ctx, q, accountID, deviceID, sessionHash, nowMs); err != nil {
		return ar, err
	}
	if allow == nil {
		return ar, nil
	}
	active, err := q.listActiveDevices(ctx, accountID[:])
	if err != nil {
		return ar, err
	}
	position := len(active)
	for i, id := range active {
		if string(id) == string(deviceID[:]) {
			position = i
		}
	}
	return ar, allow(ar.Plan, position)
}

// dropSnapshot deletes a snapshot with its parts and heads and gives its
// bytes back to the account.
func dropSnapshot(ctx context.Context, q queries, accountID []byte, s snapshotRow) error {
	n, err := q.deleteSnapshot(ctx, s.ID)
	if err != nil || n == 0 {
		return err
	}
	if s.BytesDone > 0 {
		if _, err := q.addSyncBytes(ctx, accountID, -s.BytesDone); err != nil {
			return err
		}
	}
	return nil
}

// CreateSnapshot starts a snapshot of one collection. It replaces any
// snapshot of the same collection the device has not finished.
func (d *DB) CreateSnapshot(ctx context.Context, s NewSnapshot) (ids.ID, error) {
	id := ids.New()
	err := d.b.writeTx(ctx, func(q queries) error {
		ar, err := lockForWrite(ctx, q, s.AccountID, s.DeviceID, s.SessionHash, s.NowMs, s.Allow)
		if err != nil {
			return err
		}
		if s.Epoch != uint64(ar.Epoch) {
			return ErrStaleEpoch
		}
		for _, h := range s.Heads {
			head, err := q.getFeedHead(ctx, s.AccountID[:], h.DeviceID[:], s.Collection)
			if errors.Is(err, ErrNotFound) {
				return ErrNoFeed
			}
			if err != nil {
				return err
			}
			if h.Seq == 0 || h.Seq > uint64(head) {
				return ErrNoFeed
			}
		}
		all, err := q.listSnapshots(ctx, s.AccountID[:])
		if err != nil {
			return err
		}
		used := ar.SyncBytes
		for _, old := range all {
			if !old.Complete && old.Collection == s.Collection && string(old.DeviceID) == string(s.DeviceID[:]) {
				if err := dropSnapshot(ctx, q, s.AccountID[:], old); err != nil {
					return err
				}
				used -= old.BytesDone
			}
		}
		if err := s.Fits(ar.Plan, used, s.Size); err != nil {
			return err
		}
		if err := q.insertSnapshot(ctx, id[:], s.AccountID[:], s.DeviceID[:], s.Collection, int64(s.Epoch), s.Size, int64(s.Parts), s.NowMs, s.ExpiresMs); err != nil {
			return err
		}
		for _, h := range s.Heads {
			if err := q.insertSnapshotHead(ctx, id[:], h.DeviceID[:], int64(h.Seq)); err != nil {
				if d.b.isUnique(err) {
					return ErrNoFeed // a feed named twice
				}
				return err
			}
		}
		return nil
	})
	return id, err
}

// PutSnapshotPart stores part N of a snapshot the device is uploading, in
// order, and reports whether the snapshot is now complete. An identical
// retry of a stored part changes nothing.
func (d *DB) PutSnapshotPart(ctx context.Context, p SnapshotPart) (bool, error) {
	complete := false
	err := d.b.writeTx(ctx, func(q queries) error {
		ar, err := lockForWrite(ctx, q, p.AccountID, p.DeviceID, p.SessionHash, p.NowMs, nil)
		if err != nil {
			return err
		}
		s, err := q.getSnapshot(ctx, p.SnapshotID[:], p.AccountID[:])
		if err != nil {
			return err
		}
		if string(s.DeviceID) != string(p.DeviceID[:]) || (!s.Complete && p.NowMs >= s.ExpiresMs) {
			return ErrNotFound
		}
		if p.N < 1 || int64(p.N) > s.Parts {
			return ErrSequence
		}
		if int64(p.N) <= s.PartsDone {
			prev, err := q.getSnapshotPart(ctx, s.ID, int64(p.N))
			if err != nil {
				return err
			}
			if !bytes.Equal(prev, p.Data) {
				return ErrSequence
			}
			complete = s.Complete
			return nil
		}
		if int64(p.N) != s.PartsDone+1 {
			return ErrSequence
		}
		size := int64(len(p.Data))
		last := int64(p.N) == s.Parts
		if s.BytesDone+size > s.Size || (last && s.BytesDone+size != s.Size) {
			return ErrSnapshotSize
		}
		if err := p.Fits(ar.Plan, ar.SyncBytes, size); err != nil {
			return err
		}
		if err := q.insertSnapshotPart(ctx, s.ID, int64(p.N), p.Data); err != nil {
			return err
		}
		var done *int64
		if last {
			done = &p.NowMs
		}
		n, err := q.advanceSnapshot(ctx, s.ID, s.PartsDone, size, done)
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrConflict
		}
		if _, err := q.addSyncBytes(ctx, p.AccountID[:], size); err != nil {
			return err
		}
		complete = last
		return nil
	})
	return complete, err
}

func (d *DB) toSnapshot(ctx context.Context, q queries, s snapshotRow) (Snapshot, error) {
	id, err := ids.FromBytes(s.ID)
	if err != nil {
		return Snapshot{}, err
	}
	dev, err := ids.FromBytes(s.DeviceID)
	if err != nil {
		return Snapshot{}, err
	}
	out := Snapshot{ID: id, DeviceID: dev, Collection: s.Collection, Epoch: uint64(s.Epoch), Size: s.Size,
		Parts: int(s.Parts), CreatedMs: s.CreatedMs, CompletedMs: s.CompletedMs}
	heads, err := q.listSnapshotHeads(ctx, s.ID)
	if err != nil {
		return Snapshot{}, err
	}
	for _, h := range heads {
		fd, err := ids.FromBytes(h.FeedDeviceID)
		if err != nil {
			return Snapshot{}, err
		}
		out.Heads = append(out.Heads, FeedHead{DeviceID: fd, Collection: s.Collection, Seq: uint64(h.Seq)})
	}
	return out, nil
}

// Snapshots lists an account's complete snapshots, of one collection or of
// all when collection is empty, newest first.
func (d *DB) Snapshots(ctx context.Context, accountID ids.ID, collection string) ([]Snapshot, error) {
	q := d.b.q()
	rows, err := q.listSnapshots(ctx, accountID[:])
	if err != nil {
		return nil, err
	}
	var keep []snapshotRow
	for _, r := range rows {
		if r.Complete && (collection == "" || r.Collection == collection) {
			keep = append(keep, r)
		}
	}
	sort.Slice(keep, func(i, j int) bool { return newer(keep[i], keep[j]) })
	out := make([]Snapshot, 0, len(keep))
	for _, r := range keep {
		s, err := d.toSnapshot(ctx, q, r)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// SnapshotPartData returns part n of a complete snapshot of the account.
func (d *DB) SnapshotPartData(ctx context.Context, accountID, snapshotID ids.ID, n int) ([]byte, error) {
	q := d.b.q()
	s, err := q.getSnapshot(ctx, snapshotID[:], accountID[:])
	if err != nil {
		return nil, err
	}
	if !s.Complete || n < 1 || int64(n) > s.Parts {
		return nil, ErrNotFound
	}
	return q.getSnapshotPart(ctx, s.ID, int64(n))
}

// Compact removes what an account no longer needs, in one transaction
// holding its lock:
//
//  1. ops covered by the newest complete snapshot of their collection
//     that every other active device has acknowledged;
//  2. pending snapshots past their expiry;
//  3. restore points (complete snapshots older than the newest of their
//     collection) completed before restoreCutoffMs;
//  4. while the account is over limitBytes, its oldest restore points.
//
// It never removes the newest complete snapshot of a collection, nor an op
// that snapshot does not cover.
func (d *DB) Compact(ctx context.Context, accountID ids.ID, nowMs, restoreCutoffMs, limitBytes int64) (Compaction, error) {
	var c Compaction
	err := d.b.writeTx(ctx, func(q queries) error {
		c = Compaction{}
		ar, err := q.getAccount(ctx, accountID[:], true)
		if err != nil {
			return err
		}
		used := ar.SyncBytes
		snaps, err := q.listSnapshots(ctx, accountID[:])
		if err != nil {
			return err
		}
		newest := map[string]snapshotRow{}
		var points []snapshotRow
		for _, s := range snaps {
			if !s.Complete {
				if nowMs >= s.ExpiresMs {
					if err := dropSnapshot(ctx, q, accountID[:], s); err != nil {
						return err
					}
					c.Snapshots++
					c.Bytes += s.BytesDone
					used -= s.BytesDone
				}
				continue
			}
			if cur, ok := newest[s.Collection]; !ok || newer(s, cur) {
				if ok {
					points = append(points, cur)
				}
				newest[s.Collection] = s
			} else {
				points = append(points, s)
			}
		}

		// 1. Covered ops.
		active, err := q.listActiveDevices(ctx, accountID[:])
		if err != nil {
			return err
		}
		acks, err := q.listAccountAcks(ctx, accountID[:])
		if err != nil {
			return err
		}
		acked := map[string]int64{} // reader|feed device|collection -> seq
		for _, a := range acks {
			acked[string(a.DeviceID)+"|"+string(a.FeedDeviceID)+"|"+a.Collection] = a.Seq
		}
		feeds, err := q.listFeeds(ctx, accountID[:])
		if err != nil {
			return err
		}
		covers := map[string]map[string]int64{} // collection -> feed device -> seq
		for col, s := range newest {
			heads, err := q.listSnapshotHeads(ctx, s.ID)
			if err != nil {
				return err
			}
			m := map[string]int64{}
			for _, h := range heads {
				m[string(h.FeedDeviceID)] = h.Seq
			}
			covers[col] = m
		}
		for _, f := range feeds {
			safe := covers[f.Collection][string(f.DeviceID)]
			for _, reader := range active {
				if string(reader) == string(f.DeviceID) {
					continue
				}
				safe = min(safe, acked[string(reader)+"|"+string(f.DeviceID)+"|"+f.Collection])
			}
			if safe <= 0 {
				continue
			}
			b, err := q.sumOpBytesUpTo(ctx, accountID[:], f.DeviceID, f.Collection, safe)
			if err != nil {
				return err
			}
			n, err := q.deleteOpsUpTo(ctx, accountID[:], f.DeviceID, f.Collection, safe)
			if err != nil {
				return err
			}
			if n > 0 {
				if _, err := q.addSyncBytes(ctx, accountID[:], -b); err != nil {
					return err
				}
				c.Ops += n
				c.Bytes += b
				used -= b
			}
		}

		// 3 and 4. Restore points, oldest first.
		sort.Slice(points, func(i, j int) bool { return newer(points[j], points[i]) })
		for _, s := range points {
			if s.CompletedMs >= restoreCutoffMs && used <= limitBytes {
				continue
			}
			if err := dropSnapshot(ctx, q, accountID[:], s); err != nil {
				return err
			}
			c.Snapshots++
			c.Bytes += s.BytesDone
			used -= s.BytesDone
		}
		return nil
	})
	return c, err
}

// AccountIDs pages through every account id, for the janitor.
func (d *DB) AccountIDs(ctx context.Context, after ids.ID, limit int) ([]ids.ID, error) {
	rows, err := d.b.q().listAccountIDs(ctx, after[:], int32(limit))
	if err != nil {
		return nil, err
	}
	out := make([]ids.ID, 0, len(rows))
	for _, r := range rows {
		id, err := ids.FromBytes(r)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}
