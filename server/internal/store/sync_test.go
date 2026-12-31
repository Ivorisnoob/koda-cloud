package store

import (
	"bytes"
	"context"
	"errors"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ivorisnoob/koda-cloud/server/internal/chain/chaintest"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
)

func allowAll(string, int) error { return nil }

func fitsAll(string, int64, int64) error { return nil }

type syncer struct {
	t    *testing.T
	db   *DB
	acct *chaintest.Account
	dev  *chaintest.Device
	tok  []byte
	// clock spaces out the snapshots a test makes.
	clock int64
}

func newSyncer(t *testing.T, db *DB, acct *chaintest.Account, d *chaintest.Device) *syncer {
	t.Helper()
	tok, err := session(t, db, acct, d)
	if err != nil {
		t.Fatal(err)
	}
	return &syncer{t: t, db: db, acct: acct, dev: d, tok: tok}
}

func (s *syncer) push(ops ...NewOp) ([]FeedHead, error) {
	return s.db.PushOps(context.Background(), Push{
		AccountID: s.acct.ID, DeviceID: s.dev.ID, SessionHash: s.tok, Ops: ops, NowMs: 2000, Allow: allowAll, Fits: fitsAll,
	})
}

func op(collection string, seq uint64, body string) NewOp {
	return NewOp{Collection: collection, Seq: seq, Ciphertext: []byte(body)}
}

func TestPushPullAck(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		acct, first := newAccount(t, db, "sync")
		second := chaintest.NewDevice(t.Name() + ids.New().String())
		if err := appendLink(t, db, acct, first, acct.Add(second)); err != nil {
			t.Fatal(err)
		}
		a, b := newSyncer(t, db, acct, first), newSyncer(t, db, acct, second)

		heads, err := a.push(op("likes", 1, "l1"), op("history", 1, "h1"), op("likes", 2, "l2"))
		if err != nil {
			t.Fatal(err)
		}
		if len(heads) != 2 || heads[0].Collection != "likes" || heads[0].Seq != 2 || heads[1].Seq != 1 || heads[0].DeviceID != first.ID {
			t.Fatalf("heads %+v", heads)
		}
		if _, err := b.push(op("likes", 1, "b1")); err != nil {
			t.Fatal(err)
		}

		// Each device reads the others' ops, in the order they were stored.
		got, next, more, err := db.PullOps(ctx, acct.ID, second.ID, 0, 10, 1<<20)
		if err != nil || more || len(got) != 3 || string(got[0].Ciphertext) != "l1" || string(got[2].Ciphertext) != "l2" || next != 4 {
			t.Fatalf("pull: %+v next %d more %v %v", got, next, more, err)
		}
		if got[1].Collection != "history" || got[1].DeviceID != first.ID || got[1].ReceivedMs != 2000 {
			t.Fatalf("op fields: %+v", got[1])
		}
		got, next, _, _ = db.PullOps(ctx, acct.ID, first.ID, 0, 10, 1<<20)
		if len(got) != 1 || string(got[0].Ciphertext) != "b1" || next != 4 {
			t.Fatalf("first's pull: %+v %d", got, next)
		}
		// Paging by count and by size.
		got, next, more, _ = db.PullOps(ctx, acct.ID, second.ID, 0, 2, 1<<20)
		if len(got) != 2 || !more || next != got[1].Pos {
			t.Fatalf("page: %+v %d %v", got, next, more)
		}
		got, _, more, _ = db.PullOps(ctx, acct.ID, second.ID, next, 2, 1<<20)
		if len(got) != 1 || more || string(got[0].Ciphertext) != "l2" {
			t.Fatalf("second page: %+v", got)
		}
		got, _, more, _ = db.PullOps(ctx, acct.ID, second.ID, 0, 10, 1)
		if len(got) != 1 || !more {
			t.Fatalf("size page: %+v %v", got, more)
		}
		if _, _, _, err := db.PullOps(ctx, acct.ID, second.ID, 5, 10, 1<<20); !errors.Is(err, ErrBadCursor) {
			t.Fatalf("cursor past the end: %v", err)
		}

		// Acknowledgements name existing feeds and only move forward.
		if err := db.Ack(ctx, acct.ID, second.ID, []FeedHead{{first.ID, "likes", 2}}, 3000); err != nil {
			t.Fatal(err)
		}
		if err := db.Ack(ctx, acct.ID, second.ID, []FeedHead{{first.ID, "likes", 1}}, 3001); err != nil {
			t.Fatal(err)
		}
		acks, err := db.Acks(ctx, acct.ID, second.ID)
		if err != nil || len(acks) != 1 || acks[0].Seq != 2 {
			t.Fatalf("acks %+v %v", acks, err)
		}
		for _, bad := range []FeedHead{{first.ID, "likes", 3}, {first.ID, "taste", 1}, {ids.New(), "likes", 1}} {
			if err := db.Ack(ctx, acct.ID, second.ID, []FeedHead{bad}, 3002); !errors.Is(err, ErrNoFeed) {
				t.Fatalf("ack %+v: %v", bad, err)
			}
		}
	})
}

func TestPushSequenceAndRetry(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		acct, first := newAccount(t, db, "seq")
		a := newSyncer(t, db, acct, first)
		if _, err := a.push(op("likes", 1, "one"), op("likes", 2, "two")); err != nil {
			t.Fatal(err)
		}
		// A retry of stored ops changes nothing, alone or followed by new ones.
		heads, err := a.push(op("likes", 2, "two"))
		if err != nil || heads[0].Seq != 2 {
			t.Fatalf("retry: %+v %v", heads, err)
		}
		if _, err := a.push(op("likes", 1, "one"), op("likes", 2, "two"), op("likes", 3, "three")); err != nil {
			t.Fatalf("retry then new: %v", err)
		}
		for name, ops := range map[string][]NewOp{
			"changed retry":  {op("likes", 2, "TWO")},
			"gap":            {op("likes", 5, "five")},
			"zero":           {op("likes", 0, "zero")},
			"twice, changed": {op("likes", 4, "four"), op("likes", 4, "FOUR")},
			"twice, epoch":   {op("likes", 4, "four"), {Collection: "likes", Seq: 4, Epoch: 1, Ciphertext: []byte("four")}},
			"out of order":   {op("likes", 5, "five"), op("likes", 4, "four")},
		} {
			if _, err := a.push(ops...); !errors.Is(err, ErrSequence) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		// A refused push stores none of its ops.
		if _, err := a.push(op("history", 1, "h"), op("likes", 9, "x")); !errors.Is(err, ErrSequence) {
			t.Fatal(err)
		}
		if _, err := a.push(op("history", 1, "other")); err != nil {
			t.Fatalf("the refused push left history behind: %v", err)
		}
		if _, err := a.push(NewOp{Collection: "likes", Seq: 4, Epoch: 1, Ciphertext: []byte("x")}); !errors.Is(err, ErrStaleEpoch) {
			t.Fatalf("future epoch: %v", err)
		}
		pos, _ := db.b.q().getOpPos(ctx, acct.ID[:])
		if pos != 4 {
			t.Fatalf("op_pos %d", pos)
		}
	})
}

func TestPushEpochAndRemoval(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		acct, first := newAccount(t, db, "epoch")
		second := chaintest.NewDevice(t.Name() + ids.New().String())
		if err := appendLink(t, db, acct, first, acct.Add(second)); err != nil {
			t.Fatal(err)
		}
		a, b := newSyncer(t, db, acct, first), newSyncer(t, db, acct, second)
		if _, err := a.push(op("likes", 1, "e0")); err != nil {
			t.Fatal(err)
		}
		if err := appendLink(t, db, acct, first, acct.Remove(second)); err != nil {
			t.Fatal(err)
		}
		// The account is at epoch 1 now: epoch 0 ops are refused, but a
		// retry of one stored before the move is still recognised.
		if _, err := a.push(op("likes", 2, "e0 late")); !errors.Is(err, ErrStaleEpoch) {
			t.Fatalf("old epoch: %v", err)
		}
		if _, err := a.push(op("likes", 1, "e0")); err != nil {
			t.Fatalf("retry across the epoch: %v", err)
		}
		if _, err := a.push(NewOp{Collection: "likes", Seq: 2, Epoch: 1, Ciphertext: []byte("e1")}); err != nil {
			t.Fatal(err)
		}
		// The removed device's session is gone.
		if _, err := b.push(op("likes", 1, "x")); !errors.Is(err, ErrSessionGone) {
			t.Fatalf("removed device: %v", err)
		}
	})
}

func TestPushAllowAndConcurrency(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		acct, first := newAccount(t, db, "allow")
		a := newSyncer(t, db, acct, first)
		refuse := errors.New("refused")
		var gotPlan string
		gotPos := -1
		_, err := db.PushOps(context.Background(), Push{
			AccountID: acct.ID, DeviceID: first.ID, SessionHash: a.tok, Ops: []NewOp{op("likes", 1, "x")}, NowMs: 2000,
			Allow: func(plan string, position int) error { gotPlan, gotPos = plan, position; return refuse },
			Fits:  fitsAll,
		})
		if !errors.Is(err, refuse) || gotPlan != "" || gotPos != 0 {
			t.Fatalf("allow: %v %q %d", err, gotPlan, gotPos)
		}

		// Concurrent pushes to one feed: each seq is stored once.
		const n = 8
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[i] = a.push(op("likes", 1, string(rune('a'+i))))
			}()
		}
		wg.Wait()
		ok := 0
		for _, err := range errs {
			if err == nil {
				ok++
			} else if !errors.Is(err, ErrSequence) {
				t.Fatalf("push: %v", err)
			}
		}
		if ok != 1 {
			t.Fatalf("%d pushes of seq 1 succeeded", ok)
		}
	})
}

func TestSyncBytes(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		acct, first := newAccount(t, db, "bytes")
		a := newSyncer(t, db, acct, first)
		if _, err := a.push(op("likes", 1, "12345"), op("history", 1, "123")); err != nil {
			t.Fatal(err)
		}
		// Retries add nothing.
		if _, err := a.push(op("likes", 1, "12345")); err != nil {
			t.Fatal(err)
		}
		got, err := db.Account(ctx, acct.ID)
		if err != nil || got.SyncBytes != 8 {
			t.Fatalf("sync bytes %d %v", got.SyncBytes, err)
		}
		// Fits sees the usage and the growth, and a refusal stores nothing.
		full := errors.New("full")
		var used, added int64
		_, err = db.PushOps(ctx, Push{
			AccountID: acct.ID, DeviceID: first.ID, SessionHash: a.tok, NowMs: 2000, Allow: allowAll,
			Ops:  []NewOp{op("likes", 1, "12345"), op("likes", 2, "1234567")},
			Fits: func(_ string, u, n int64) error { used, added = u, n; return full },
		})
		if !errors.Is(err, full) || used != 8 || added != 7 {
			t.Fatalf("fits: %v used %d added %d", err, used, added)
		}
		if got, _ := db.Account(ctx, acct.ID); got.SyncBytes != 8 {
			t.Fatalf("refused push counted: %d", got.SyncBytes)
		}
		// A push of retries only never asks.
		_, err = db.PushOps(ctx, Push{
			AccountID: acct.ID, DeviceID: first.ID, SessionHash: a.tok, NowMs: 2000, Allow: allowAll,
			Ops:  []NewOp{op("likes", 1, "12345")},
			Fits: func(string, int64, int64) error { return full },
		})
		if err != nil {
			t.Fatalf("retry refused: %v", err)
		}
	})
}

func TestPushCutOff(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		acct, first := newAccount(t, db, "cut")
		a := newSyncer(t, db, acct, first)
		ops := []NewOp{op("likes", 1, "one"), op("history", 1, "h"), op("likes", 2, "two")}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		// The request ends just as the ops are about to be written.
		_, err := db.PushOps(ctx, Push{
			AccountID: acct.ID, DeviceID: first.ID, SessionHash: a.tok, Ops: ops, NowMs: 2000, Allow: allowAll,
			Fits: func(string, int64, int64) error { cancel(); return nil },
		})
		if err == nil {
			t.Fatal("a push whose request ended was stored")
		}
		got, err := db.Account(context.Background(), acct.ID)
		if err != nil || got.SyncBytes != 0 {
			t.Fatalf("it left %d bytes behind: %v", got.SyncBytes, err)
		}
		// The device pushes again, and once more when that answer is lost.
		for range 2 {
			heads, err := a.push(ops...)
			if err != nil || heads[0].Seq != 2 || heads[1].Seq != 1 {
				t.Fatalf("again: %+v %v", heads, err)
			}
		}
	})
}

// TestPushAgainstTheRules pushes at random, right and wrong, and compares
// every answer and everything stored with the rules of spec/v1/sync.md taken
// one op at a time.
func TestPushAgainstTheRules(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		seed := rand.Uint64()
		t.Logf("seed %d", seed)
		r := rand.New(rand.NewPCG(seed, 0))
		acct, first := newAccount(t, db, "rules")
		reader := chaintest.NewDevice(t.Name() + ids.New().String())
		if err := appendLink(t, db, acct, first, acct.Add(reader)); err != nil {
			t.Fatal(err)
		}
		a := newSyncer(t, db, acct, first)
		collections := []string{"likes", "history", "taste"}
		stored := map[string][]NewOp{}
		var order []NewOp
		size := 0
		counts := map[string]int{}
		for n := range 400 {
			ops := make([]NewOp, 1+r.IntN(12))
			head := map[string]int{}
			for _, c := range collections {
				head[c] = len(stored[c])
			}
			var made []NewOp
			for i := range ops {
				c := collections[r.IntN(len(collections))]
				seq := head[c] + 1
				body := make([]byte, 1+r.IntN(40))
				for k := range body {
					body[k] = byte(r.UintN(256))
				}
				o := NewOp{Collection: c, Seq: uint64(seq), Ciphertext: body}
				switch k := r.IntN(40); {
				case k < 14 && seq > 1:
					// Again, from the store or from earlier in this push.
					o.Seq = uint64(1 + r.IntN(seq-1))
					if int(o.Seq) <= len(stored[c]) {
						o = stored[c][o.Seq-1]
					} else {
						for _, m := range made {
							if m.Collection == c && m.Seq == o.Seq {
								o = m
							}
						}
					}
					o.Ciphertext = bytes.Clone(o.Ciphertext)
					switch r.IntN(30) {
					case 0:
						o.Ciphertext[0] ^= 1
					case 1:
						o.Ciphertext = append(o.Ciphertext, 0)
					case 2:
						o.Epoch++
					}
				case k == 14:
					o.Seq += uint64(1 + r.IntN(3))
				case k == 15:
					o.Epoch++
				default:
					head[c]++
					made = append(made, o)
				}
				ops[i] = o
			}

			// The rules.
			var want error
			next := map[string][]NewOp{}
			var added []NewOp
			var named []string
			for _, o := range ops {
				if _, ok := next[o.Collection]; !ok {
					next[o.Collection] = slices.Clone(stored[o.Collection])
					named = append(named, o.Collection)
				}
				have := next[o.Collection]
				if int(o.Seq) <= len(have) {
					if p := have[o.Seq-1]; p.Epoch != o.Epoch || !bytes.Equal(p.Ciphertext, o.Ciphertext) {
						want = ErrSequence
						break
					}
					continue
				}
				if int(o.Seq) != len(have)+1 {
					want = ErrSequence
					break
				}
				if o.Epoch != 0 {
					want = ErrStaleEpoch
					break
				}
				next[o.Collection] = append(have, o)
				added = append(added, o)
			}

			heads, err := a.push(ops...)
			if !errors.Is(err, want) {
				t.Fatalf("push %d of %+v: %v, want %v", n, ops, err, want)
			}
			if want != nil {
				counts[want.Error()]++
				continue
			}
			counts["stored"] += len(added)
			counts["again"] += len(ops) - len(added)
			if len(heads) != len(named) {
				t.Fatalf("push %d: heads %+v", n, heads)
			}
			for i, c := range named {
				if heads[i] != (FeedHead{first.ID, c, uint64(len(next[c]))}) {
					t.Fatalf("push %d: head %+v, want %s %d", n, heads[i], c, len(next[c]))
				}
				stored[c] = next[c]
			}
			order = append(order, added...)
			for _, o := range added {
				size += len(o.Ciphertext)
			}
		}
		t.Log(counts)

		var got []PulledOp
		for after, more := int64(0), true; more; {
			var page []PulledOp
			var err error
			page, after, more, err = db.PullOps(ctx, acct.ID, reader.ID, after, 500, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, page...)
		}
		if len(got) != len(order) {
			t.Fatalf("%d ops stored, want %d", len(got), len(order))
		}
		for i, o := range order {
			g := got[i]
			if g.Pos != int64(i+1) || g.DeviceID != first.ID || g.Collection != o.Collection || g.Seq != o.Seq ||
				g.Epoch != o.Epoch || !bytes.Equal(g.Ciphertext, o.Ciphertext) || g.ReceivedMs != 2000 {
				t.Fatalf("op %d: %+v, want %+v", i, g, o)
			}
		}
		if acc, err := db.Account(ctx, acct.ID); err != nil || acc.SyncBytes != int64(size) {
			t.Fatalf("sync bytes %d, want %d: %v", acc.SyncBytes, size, err)
		}
	})
}

// TestPushTimings prints how long full pushes take, for comparing two versions
// of the store. It only runs with KODA_BENCH=1. Against a database a network
// away (KODA_CLOUD_TEST_DATABASE_URL) the trips to it are what counts.
func TestPushTimings(t *testing.T) {
	if os.Getenv("KODA_BENCH") == "" {
		t.Skip("KODA_BENCH is not set")
	}
	eachDialect(t, func(t *testing.T, db *DB) {
		acct, first := newAccount(t, db, "timings")
		a := newSyncer(t, db, acct, first)
		body := strings.Repeat("x", 1024)
		took := map[string][]time.Duration{}
		push := func(what string, ops ...NewOp) {
			start := time.Now()
			if _, err := a.push(ops...); err != nil {
				t.Fatal(err)
			}
			took[what] = append(took[what], time.Since(start))
		}
		seq := uint64(0)
		for range 5 {
			ops := make([]NewOp, 500)
			for i := range ops {
				seq++
				ops[i] = op("likes", seq, body)
			}
			push("500 new ops", ops...)
			push("the same 500 again", ops...)
			seq++
			push("one new op", op("likes", seq, body))
		}
		for _, what := range []string{"500 new ops", "the same 500 again", "one new op"} {
			slices.Sort(took[what])
			t.Logf("%s: median %v of %d", what, took[what][2].Round(100*time.Microsecond), len(took[what]))
		}
	})
}
