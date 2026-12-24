// Transactions that touch more than one account (friends, mail, groups).
//
// Their locks are always taken in one order, so PostgreSQL cannot deadlock:
// accounts in id order, then a username, then groups in id order, then mail
// queues in device id order. A transaction that adds a row naming an account
// holds that account's lock, because the foreign key's check would wait for
// it. Mail is therefore collected while a transaction runs and written last,
// by flush.

package store

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
)

// Errors of the friends queries.
var (
	ErrUsernameTaken  = errors.New("store: username taken")
	ErrAlreadyFriends = errors.New("store: already friends")
	ErrNotAMember     = errors.New("store: not a member of the group")
	ErrEpochConflict  = errors.New("store: not the group's epoch")
	// ErrCannotAdd is a commit that adds a device which is not active, or
	// not the owner's or a friend's. It is told apart from ErrNotFound,
	// which means there is no such group.
	ErrCannotAdd = errors.New("store: device cannot be added")
	// ErrIDInUse is an id a client chose that names something else.
	ErrIDInUse = errors.New("store: id in use")
)

// LimitError is a limit that was reached, by its name on the wire.
type LimitError struct{ Limit string }

func (e *LimitError) Error() string { return "store: limit " + e.Limit }

// Actor is the device a request comes from and the session it came with,
// both checked again under the account's lock.
type Actor struct {
	Account     ids.ID
	Device      ids.ID
	SessionHash []byte
	NowMs       int64
}

// DeviceRef is a device and its account.
type DeviceRef struct {
	Account ids.ID
	Device  ids.ID
}

// Change is what a committed transaction did that connected devices should
// hear of. It holds ids only.
type Change struct {
	// By is the device that made it, or zero. It is not told.
	By ids.ID
	// Mail lists the devices something was mailed to.
	Mail []DeviceRef
	// Friends lists the accounts whose friends or requests changed, or a
	// friend's chain, card or username.
	Friends []ids.ID
	// Groups lists the groups whose members changed or that ended.
	Groups []ids.ID
	// Hosts lists accounts that came to own a room.
	Hosts []ids.ID
}

// Watch sets the function told of every change once it is committed. Call it
// before the store is in use.
func (d *DB) Watch(fn func(Change)) { d.watch = fn }

// txn is one such transaction.
type txn struct {
	d      *DB
	q      queries
	nowMs  int64
	change Change
	mail   map[ids.ID]*outbox
	bodies []*mailBody
}

// changeTx runs fn in a write transaction, writes the mail it collected, and
// tells the watcher once all of it is committed.
func (d *DB) changeTx(ctx context.Context, by ids.ID, nowMs int64, fn func(t *txn) error) error {
	var t *txn
	err := d.b.writeTx(ctx, func(q queries) error {
		t = &txn{d: d, q: q, nowMs: nowMs, change: Change{By: by}, mail: map[ids.ID]*outbox{}}
		if err := fn(t); err != nil {
			return err
		}
		return t.flush(ctx)
	})
	if err != nil {
		return err
	}
	if d.watch != nil {
		d.watch(t.change)
	}
	return nil
}

// actorTx is changeTx on behalf of a device: it locks the device's account
// and the others named, and checks the session under the locks. An account
// that does not exist is ErrNotFound.
func (d *DB) actorTx(ctx context.Context, by Actor, others []ids.ID, fn func(t *txn, accounts map[ids.ID]Account) error) error {
	return d.changeTx(ctx, by.Device, by.NowMs, func(t *txn) error {
		accounts, err := t.lockAccounts(ctx, append([]ids.ID{by.Account}, others...))
		if err != nil {
			return err
		}
		if err := checkSubmitter(ctx, t.q, by.Account, by.Device, by.SessionHash, by.NowMs); err != nil {
			return err
		}
		return fn(t, accounts)
	})
}

// lockAccounts locks accounts in id order.
func (t *txn) lockAccounts(ctx context.Context, accounts []ids.ID) (map[ids.ID]Account, error) {
	out := make(map[ids.ID]Account, len(accounts))
	for _, id := range sorted(accounts) {
		r, err := t.q.getAccount(ctx, id[:], true)
		if err != nil {
			return nil, err
		}
		if out[id], err = toAccount(r); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (t *txn) friendsChanged(accounts ...ids.ID) {
	t.change.Friends = append(t.change.Friends, accounts...)
}

// sorted returns the distinct ids in order.
func sorted(in []ids.ID) []ids.ID {
	out := slices.Clone(in)
	slices.SortFunc(out, compareIDs)
	return slices.Compact(out)
}

func compareIDs(a, b ids.ID) int { return bytes.Compare(a[:], b[:]) }

func toIDs(rows [][]byte) ([]ids.ID, error) {
	out := make([]ids.ID, len(rows))
	for i, r := range rows {
		id, err := ids.FromBytes(r)
		if err != nil {
			return nil, err
		}
		out[i] = id
	}
	return out, nil
}

// toOptionalID maps a missing id to the zero one.
func toOptionalID(b []byte) (ids.ID, error) {
	if len(b) == 0 {
		return ids.ID{}, nil
	}
	return ids.FromBytes(b)
}

// optional maps the zero id to a missing one.
func optional(id ids.ID) []byte {
	if id.IsZero() {
		return nil
	}
	return id.Bytes()
}

// mapRows converts one dialect's rows to the neutral ones.
func mapRows[R, N any](rows []R, err error, conv func(R) N) ([]N, error) {
	if err != nil {
		return nil, err
	}
	out := make([]N, len(rows))
	for i, r := range rows {
		out[i] = conv(r)
	}
	return out, nil
}
