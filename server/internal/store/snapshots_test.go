package store

import (
	"context"
	"errors"
	"testing"

	"github.com/Ivorisnoob/koda-cloud/server/internal/chain/chaintest"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
)

// snapshot uploads a whole snapshot, each a millisecond after the last so
// their order is plain.
func (s *syncer) snapshot(collection string, heads []FeedHead, parts ...string) (ids.ID, error) {
	s.clock++
	now := 2000 + s.clock
	size := 0
	for _, p := range parts {
		size += len(p)
	}
	id, err := s.db.CreateSnapshot(context.Background(), NewSnapshot{
		AccountID: s.acct.ID, DeviceID: s.dev.ID, SessionHash: s.tok, Collection: collection,
		Size: int64(size), Parts: len(parts), Heads: heads, NowMs: now, ExpiresMs: 3000,
		Allow: allowAll, Fits: fitsAll,
	})
	if err != nil {
		return id, err
	}
	for i, p := range parts {
		if _, err := s.part(id, i+1, p, now); err != nil {
			return id, err
		}
	}
	return id, nil
}

func (s *syncer) part(id ids.ID, n int, data string, now int64) (bool, error) {
	return s.db.PutSnapshotPart(context.Background(), SnapshotPart{
		AccountID: s.acct.ID, DeviceID: s.dev.ID, SessionHash: s.tok, SnapshotID: id,
		N: n, Data: []byte(data), NowMs: now, Fits: fitsAll,
	})
}

func syncBytes(t *testing.T, db *DB, acct *chaintest.Account) int64 {
	t.Helper()
	a, err := db.Account(context.Background(), acct.ID)
	if err != nil {
		t.Fatal(err)
	}
	return a.SyncBytes
}

func TestSnapshotUpload(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		acct, first := newAccount(t, db, "snap")
		a := newSyncer(t, db, acct, first)
		if _, err := a.push(op("likes", 1, "x"), op("likes", 2, "y")); err != nil {
			t.Fatal(err)
		}
		heads := []FeedHead{{first.ID, "likes", 2}}
		id, err := db.CreateSnapshot(ctx, NewSnapshot{
			AccountID: acct.ID, DeviceID: first.ID, SessionHash: a.tok, Collection: "likes",
			Size: 7, Parts: 2, Heads: heads, NowMs: 2000, ExpiresMs: 3000, Allow: allowAll, Fits: fitsAll,
		})
		if err != nil {
			t.Fatal(err)
		}
		// Pending snapshots are not listed or readable.
		if got, _ := db.Snapshots(ctx, acct.ID, ""); len(got) != 0 {
			t.Fatalf("pending listed: %+v", got)
		}
		if _, err := a.part(id, 2, "def", 2000); !errors.Is(err, ErrSequence) {
			t.Fatalf("part out of order: %v", err)
		}
		if done, err := a.part(id, 1, "abcd", 2000); err != nil || done {
			t.Fatalf("part 1: %v %v", done, err)
		}
		if done, err := a.part(id, 1, "abcd", 2000); err != nil || done {
			t.Fatalf("retry of part 1: %v %v", done, err)
		}
		if _, err := a.part(id, 1, "ABCD", 2000); !errors.Is(err, ErrSequence) {
			t.Fatalf("changed part 1: %v", err)
		}
		if _, err := a.part(id, 2, "de", 2000); !errors.Is(err, ErrSnapshotSize) {
			t.Fatalf("short last part: %v", err)
		}
		if done, err := a.part(id, 2, "efg", 2000); err != nil || !done {
			t.Fatalf("part 2: %v %v", done, err)
		}
		if done, err := a.part(id, 2, "efg", 2000); err != nil || !done {
			t.Fatalf("retry after completion: %v %v", done, err)
		}
		got, err := db.Snapshots(ctx, acct.ID, "likes")
		if err != nil || len(got) != 1 || got[0].ID != id || got[0].Size != 7 || got[0].Parts != 2 ||
			len(got[0].Heads) != 1 || got[0].Heads[0].Seq != 2 || got[0].CompletedMs != 2000 {
			t.Fatalf("listed %+v %v", got, err)
		}
		if b, err := db.SnapshotPartData(ctx, acct.ID, id, 2); err != nil || string(b) != "efg" {
			t.Fatalf("read part: %q %v", b, err)
		}
		if _, err := db.SnapshotPartData(ctx, acct.ID, id, 3); !errors.Is(err, ErrNotFound) {
			t.Fatalf("part 3: %v", err)
		}
		other, _ := newAccount(t, db, "other")
		if _, err := db.SnapshotPartData(ctx, other.ID, id, 1); !errors.Is(err, ErrNotFound) {
			t.Fatalf("another account read it: %v", err)
		}
		if got := syncBytes(t, db, acct); got != 2+7 {
			t.Fatalf("sync bytes %d", got)
		}
	})
}

func TestSnapshotRules(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		acct, first := newAccount(t, db, "snaprules")
		second := chaintest.NewDevice(t.Name() + ids.New().String())
		if err := appendLink(t, db, acct, first, acct.Add(second)); err != nil {
			t.Fatal(err)
		}
		a, b := newSyncer(t, db, acct, first), newSyncer(t, db, acct, second)
		if _, err := a.push(op("likes", 1, "x")); err != nil {
			t.Fatal(err)
		}
		for name, heads := range map[string][]FeedHead{
			"past head":        {{first.ID, "likes", 2}},
			"no such feed":     {{second.ID, "likes", 1}},
			"zero":             {{first.ID, "likes", 0}},
			"named twice":      {{first.ID, "likes", 1}, {first.ID, "likes", 1}},
			"other account":    {{ids.New(), "likes", 1}},
			"other collection": {{first.ID, "history", 1}},
		} {
			col := "likes"
			if name == "other collection" {
				col = "history"
			}
			if _, err := a.snapshot(col, heads, "abc"); !errors.Is(err, ErrNoFeed) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		_, err := db.CreateSnapshot(ctx, NewSnapshot{
			AccountID: acct.ID, DeviceID: first.ID, SessionHash: a.tok, Collection: "likes", Epoch: 1,
			Size: 1, Parts: 1, NowMs: 2000, ExpiresMs: 3000, Allow: allowAll, Fits: fitsAll,
		})
		if !errors.Is(err, ErrStaleEpoch) {
			t.Fatalf("epoch: %v", err)
		}

		// Only the device that started a snapshot uploads its parts, and only
		// before it expires.
		id, err := db.CreateSnapshot(ctx, NewSnapshot{
			AccountID: acct.ID, DeviceID: first.ID, SessionHash: a.tok, Collection: "likes",
			Size: 2, Parts: 2, NowMs: 2000, ExpiresMs: 3000, Allow: allowAll, Fits: fitsAll,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.part(id, 1, "a", 2000); !errors.Is(err, ErrNotFound) {
			t.Fatalf("other device: %v", err)
		}
		if _, err := a.part(id, 1, "a", 3000); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expired: %v", err)
		}
		if _, err := a.part(id, 1, "a", 2500); err != nil {
			t.Fatal(err)
		}
		// Starting another snapshot of the collection replaces the pending one
		// and gives its bytes back.
		before := syncBytes(t, db, acct)
		if _, err := a.snapshot("likes", nil, "zz"); err != nil {
			t.Fatal(err)
		}
		if _, err := a.part(id, 2, "b", 2500); !errors.Is(err, ErrNotFound) {
			t.Fatalf("replaced snapshot still open: %v", err)
		}
		if got := syncBytes(t, db, acct); got != before-1+2 {
			t.Fatalf("sync bytes %d, before %d", got, before)
		}
	})
}

func TestCompaction(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		acct, first := newAccount(t, db, "compact")
		second := chaintest.NewDevice(t.Name() + ids.New().String())
		if err := appendLink(t, db, acct, first, acct.Add(second)); err != nil {
			t.Fatal(err)
		}
		a := newSyncer(t, db, acct, first)
		if _, err := a.push(op("likes", 1, "aaaa"), op("likes", 2, "bbbb"), op("likes", 3, "cccc")); err != nil {
			t.Fatal(err)
		}
		const never = 0 // restore cutoff that keeps every restore point
		big := int64(1 << 40)

		// No snapshot: nothing goes.
		if c, err := db.Compact(ctx, acct.ID, 2000, never, big); err != nil || c.Ops != 0 {
			t.Fatalf("no snapshot: %+v %v", c, err)
		}
		// A snapshot covering 1 and 2, but the second device has not
		// acknowledged anything: nothing goes.
		s1, err := a.snapshot("likes", []FeedHead{{first.ID, "likes", 2}}, "S1")
		if err != nil {
			t.Fatal(err)
		}
		if c, _ := db.Compact(ctx, acct.ID, 2000, never, big); c.Ops != 0 {
			t.Fatalf("unacknowledged ops compacted: %+v", c)
		}
		// Acknowledged up to 3, covered up to 2: ops 1 and 2 go, 3 stays.
		if err := db.Ack(ctx, acct.ID, second.ID, []FeedHead{{first.ID, "likes", 3}}, 2000); err != nil {
			t.Fatal(err)
		}
		c, err := db.Compact(ctx, acct.ID, 2000, never, big)
		if err != nil || c.Ops != 2 || c.Bytes != 8 {
			t.Fatalf("compaction: %+v %v", c, err)
		}
		got, _, _, _ := db.PullOps(ctx, acct.ID, second.ID, 0, 10, 1<<20)
		if len(got) != 1 || got[0].Seq != 3 {
			t.Fatalf("left %+v", got)
		}
		if b := syncBytes(t, db, acct); b != 4+2 {
			t.Fatalf("sync bytes %d", b)
		}
		// A retry of a compacted op cannot be checked any more; it is
		// refused rather than stored again.
		if _, err := a.push(op("likes", 1, "aaaa")); !errors.Is(err, ErrSequence) {
			t.Fatalf("retry of compacted op: %v", err)
		}

		// A newer snapshot makes the first a restore point. It stays until
		// the cutoff passes it, and the newest is never removed.
		s2, err := a.snapshot("likes", []FeedHead{{first.ID, "likes", 3}}, "S2--")
		if err != nil {
			t.Fatal(err)
		}
		if c, _ := db.Compact(ctx, acct.ID, 2000, never, big); c.Snapshots != 0 || c.Ops != 1 {
			t.Fatalf("restore point kept, op 3 covered now: %+v", c)
		}
		if c, _ := db.Compact(ctx, acct.ID, 2000, 2005, big); c.Snapshots != 1 {
			t.Fatalf("expired restore point: %+v", c)
		}
		list, _ := db.Snapshots(ctx, acct.ID, "likes")
		if len(list) != 1 || list[0].ID != s2 || list[0].ID == s1 {
			t.Fatalf("snapshots %+v", list)
		}
		if c, _ := db.Compact(ctx, acct.ID, 9_999_999, 9_999_999, 0); c.Snapshots != 0 {
			t.Fatalf("newest snapshot removed: %+v", c)
		}
		if b := syncBytes(t, db, acct); b != 4 {
			t.Fatalf("sync bytes %d", b)
		}
	})
}

func TestCompactionOverLimitAndExpiry(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		acct, first := newAccount(t, db, "overlimit")
		a := newSyncer(t, db, acct, first)
		// One device: its own snapshot is enough to compact its ops.
		if _, err := a.push(op("likes", 1, "1234")); err != nil {
			t.Fatal(err)
		}
		if _, err := a.snapshot("likes", []FeedHead{{first.ID, "likes", 1}}, "old-1"); err != nil {
			t.Fatal(err)
		}
		if _, err := a.snapshot("likes", nil, "old-2"); err != nil {
			t.Fatal(err)
		}
		if _, err := a.snapshot("likes", []FeedHead{{first.ID, "likes", 1}}, "newest"); err != nil {
			t.Fatal(err)
		}
		// A pending snapshot past its expiry goes too.
		if _, err := db.CreateSnapshot(ctx, NewSnapshot{
			AccountID: acct.ID, DeviceID: first.ID, SessionHash: a.tok, Collection: "history",
			Size: 1, Parts: 1, NowMs: 2000, ExpiresMs: 2500, Allow: allowAll, Fits: fitsAll,
		}); err != nil {
			t.Fatal(err)
		}
		// Over a 6-byte limit: restore points go oldest first until it fits,
		// or until only the newest is left.
		c, err := db.Compact(ctx, acct.ID, 3000, 0, 6)
		if err != nil || c.Ops != 1 || c.Snapshots != 3 {
			t.Fatalf("over limit: %+v %v", c, err)
		}
		list, _ := db.Snapshots(ctx, acct.ID, "")
		if len(list) != 1 || list[0].Size != 6 {
			t.Fatalf("left %+v", list)
		}
		if b := syncBytes(t, db, acct); b != 6 {
			t.Fatalf("sync bytes %d", b)
		}
	})
}
