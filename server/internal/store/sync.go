package store

import (
	"bytes"
	"context"
	"errors"
	"math"

	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
)

// Sync errors.
var (
	// ErrStaleEpoch: an op is under a key epoch other than the account's.
	ErrStaleEpoch = errors.New("store: op under another epoch")
	// ErrBadCursor: a pull cursor past the account's last op.
	ErrBadCursor = errors.New("store: cursor not valid")
	// ErrNoFeed: an acknowledgement names a feed the account does not have,
	// or a sequence number past its head.
	ErrNoFeed = errors.New("store: no such feed head")
)

// NewOp is an op being pushed.
type NewOp struct {
	Collection string
	Seq        uint64
	Epoch      uint64
	Ciphertext []byte
}

// FeedHead is the head of one device's feed for one collection.
type FeedHead struct {
	DeviceID   ids.ID
	Collection string
	Seq        uint64
}

// PulledOp is an op as another device reads it.
type PulledOp struct {
	Pos        int64
	DeviceID   ids.ID
	Collection string
	Seq        uint64
	Epoch      uint64
	Ciphertext []byte
	ReceivedMs int64
}

// Push is one push request.
type Push struct {
	AccountID   ids.ID
	DeviceID    ids.ID
	SessionHash []byte
	Ops         []NewOp
	NowMs       int64
	// Allow decides, under the account's lock, whether the device may push:
	// plan is the account's plan and position the device's 0-based place
	// among its active devices, in the order they were added.
	Allow func(plan string, position int) error
	// Fits decides, under the same lock and once the new ops are known,
	// whether the account may grow from used to used+added bytes of sync
	// storage. Retries add nothing and are never refused by it.
	Fits func(plan string, used, added int64) error
}

// opRef is a pushed op under a number of the caller's.
type opRef struct {
	N  int64
	Op NewOp
}

type opRow struct {
	Pos        int64
	DeviceID   []byte
	Collection string
	Seq        int64
	Epoch      int64
	Ciphertext []byte
	ReceivedMs int64
}

type ackRow struct {
	FeedDeviceID []byte
	Collection   string
	Seq          int64
}

// PushOps appends ops to the device's own feeds, all or none, and returns
// the head of every feed the push named, in the order first named.
//
// Inside one transaction holding the account's lock it re-checks the session
// and the device, asks p.Allow, then takes the ops in order. An op whose seq
// is at or below its feed's head is a retry: it must equal the stored op
// exactly, and changes nothing. Any other op must continue its feed exactly
// (ErrSequence) and be under the account's current epoch (ErrStaleEpoch).
// Each stored op gets the account's next position, which orders pulls.
func (d *DB) PushOps(ctx context.Context, p Push) ([]FeedHead, error) {
	var heads []FeedHead
	err := d.b.writeTx(ctx, func(q queries) error {
		heads = heads[:0]
		ar, err := q.getAccount(ctx, p.AccountID[:], true)
		if err != nil {
			return err
		}
		if err := checkSubmitter(ctx, q, p.AccountID, p.DeviceID, p.SessionHash, p.NowMs); err != nil {
			return err
		}
		active, err := q.listActiveDevices(ctx, p.AccountID[:])
		if err != nil {
			return err
		}
		position := len(active)
		for i, id := range active {
			if string(id) == string(p.DeviceID[:]) {
				position = i
			}
		}
		if err := p.Allow(ar.Plan, position); err != nil {
			return err
		}
		startPos, err := q.getOpPos(ctx, p.AccountID[:])
		if err != nil {
			return err
		}
		// Everything is read before the ops are taken, and written after, each
		// in one go: the database may be a network away, and a push holds the
		// account's lock.
		feed := map[string]int{} // collection -> index in heads
		var stored []uint64      // each feed's head before this push
		for _, op := range p.Ops {
			if _, seen := feed[op.Collection]; seen {
				continue
			}
			head, err := q.getFeedHead(ctx, p.AccountID[:], p.DeviceID[:], op.Collection)
			if errors.Is(err, ErrNotFound) {
				head = 0
			} else if err != nil {
				return err
			}
			feed[op.Collection] = len(heads)
			heads = append(heads, FeedHead{DeviceID: p.DeviceID, Collection: op.Collection, Seq: uint64(head)})
			stored = append(stored, uint64(head))
		}
		var again []opRef
		for i, op := range p.Ops {
			if op.Seq > 0 && op.Seq <= stored[feed[op.Collection]] {
				again = append(again, opRef{N: int64(i), Op: op})
			}
		}
		same := map[int64]bool{}
		if len(again) > 0 {
			ns, err := q.sameOps(ctx, p.AccountID[:], p.DeviceID[:], again)
			if err != nil {
				return err
			}
			for _, n := range ns {
				same[n] = true
			}
		}

		pos := startPos
		var added int64
		var ops []NewOp
		fresh := make([][]int, len(heads)) // each feed's new ops, as indexes in ops
		for n, op := range p.Ops {
			i := feed[op.Collection]
			head := heads[i].Seq
			if _, err := toInt64(op.Seq); err != nil || op.Seq == 0 {
				return ErrSequence
			}
			if op.Seq <= stored[i] {
				if !same[int64(n)] {
					return ErrSequence
				}
				continue
			}
			if op.Seq <= head {
				// Twice in this push.
				prev := ops[fresh[i][op.Seq-stored[i]-1]]
				if prev.Epoch != op.Epoch || !bytes.Equal(prev.Ciphertext, op.Ciphertext) {
					return ErrSequence
				}
				continue
			}
			if op.Seq != head+1 {
				return ErrSequence
			}
			if op.Epoch != uint64(ar.Epoch) {
				return ErrStaleEpoch
			}
			if pos == math.MaxInt64 {
				return ErrConflict
			}
			pos++
			fresh[i] = append(fresh[i], len(ops))
			ops = append(ops, op)
			heads[i].Seq = op.Seq
			added += int64(len(op.Ciphertext))
		}
		if len(ops) > 0 {
			if err := p.Fits(ar.Plan, ar.SyncBytes, added); err != nil {
				return err
			}
			for i, h := range heads {
				if h.Seq == stored[i] {
					continue
				}
				if err := q.setFeedHead(ctx, p.AccountID[:], p.DeviceID[:], h.Collection, int64(h.Seq)); err != nil {
					return err
				}
			}
			if err := q.insertOps(ctx, p.AccountID[:], p.DeviceID[:], startPos+1, ops, p.NowMs); err != nil {
				if d.b.isUnique(err) {
					return ErrConflict
				}
				return err
			}
			n, err := q.addSyncBytes(ctx, p.AccountID[:], added)
			if err != nil {
				return err
			}
			if n != 1 {
				return ErrConflict
			}
			n, err = q.setOpPos(ctx, p.AccountID[:], startPos, pos)
			if err != nil {
				return err
			}
			if n != 1 {
				return ErrConflict
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return heads, nil
}

// PullOps returns other devices' ops after position after, at most maxOps
// of them and about maxBytes of ciphertext (always at least one op when
// there is one), with the position to continue from and whether more are
// waiting. The page never runs past the last position read first, so ops
// committed meanwhile are left for the next pull, never skipped.
func (d *DB) PullOps(ctx context.Context, accountID, reader ids.ID, after int64, maxOps, maxBytes int) ([]PulledOp, int64, bool, error) {
	q := d.b.q()
	to, err := q.getOpPos(ctx, accountID[:])
	if err != nil {
		return nil, 0, false, err
	}
	if after < 0 || after > to {
		return nil, 0, false, ErrBadCursor
	}
	if maxOps <= 0 || maxOps >= math.MaxInt32 {
		return nil, 0, false, ErrBadCursor
	}
	rows, err := q.listOpsAfter(ctx, accountID[:], after, to, reader[:], int32(maxOps+1))
	if err != nil {
		return nil, 0, false, err
	}
	var out []PulledOp
	size := 0
	more := false
	for i, r := range rows {
		size += len(r.Ciphertext)
		if i == maxOps || (size > maxBytes && i > 0) {
			more = true
			break
		}
		dev, err := ids.FromBytes(r.DeviceID)
		if err != nil {
			return nil, 0, false, err
		}
		out = append(out, PulledOp{Pos: r.Pos, DeviceID: dev, Collection: r.Collection, Seq: uint64(r.Seq),
			Epoch: uint64(r.Epoch), Ciphertext: r.Ciphertext, ReceivedMs: r.ReceivedMs})
	}
	next := to
	if more {
		next = out[len(out)-1].Pos
	}
	return out, next, more, nil
}

// Ack records the feed heads a device has applied. Every head must name a
// feed of the account at or below its head (ErrNoFeed); acknowledgements
// never move back.
func (d *DB) Ack(ctx context.Context, accountID, deviceID ids.ID, heads []FeedHead, nowMs int64) error {
	return d.b.writeTx(ctx, func(q queries) error {
		for _, h := range heads {
			head, err := q.getFeedHead(ctx, accountID[:], h.DeviceID[:], h.Collection)
			if errors.Is(err, ErrNotFound) {
				return ErrNoFeed
			}
			if err != nil {
				return err
			}
			if h.Seq > uint64(head) {
				return ErrNoFeed
			}
			if err := q.upsertAck(ctx, accountID[:], deviceID[:], h.DeviceID[:], h.Collection, int64(h.Seq), nowMs); err != nil {
				return err
			}
		}
		return nil
	})
}

// Acks returns a device's acknowledgements.
func (d *DB) Acks(ctx context.Context, accountID, deviceID ids.ID) ([]FeedHead, error) {
	rows, err := d.b.q().listAcks(ctx, accountID[:], deviceID[:])
	if err != nil {
		return nil, err
	}
	out := make([]FeedHead, 0, len(rows))
	for _, r := range rows {
		id, err := ids.FromBytes(r.FeedDeviceID)
		if err != nil {
			return nil, err
		}
		out = append(out, FeedHead{DeviceID: id, Collection: r.Collection, Seq: uint64(r.Seq)})
	}
	return out, nil
}
