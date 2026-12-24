package store

import (
	"context"
	"crypto/subtle"
	"errors"
	"math"

	"github.com/Ivorisnoob/koda-cloud/server/internal/chain"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
)

// ErrRecoveryInUse: another account already has this recovery key.
var ErrRecoveryInUse = errors.New("store: recovery key in use")

// SpendChallenge is a signed challenge being spent: its nonce is recorded,
// once, in the transaction that acts on it (spec/v1/auth.md).
type SpendChallenge struct {
	NonceHash      []byte
	AcceptUntilMs  int64
	NonceExpiresMs int64
	// Now is read under the account's lock, so the deadline holds however
	// long the request waited for it.
	Now func() int64
}

func (c SpendChallenge) spend(ctx context.Context, q queries) error {
	if c.Now() > c.AcceptUntilMs {
		return ErrExpired
	}
	n, err := q.insertUsedChallenge(ctx, c.NonceHash, c.NonceExpiresMs)
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrReplay
	}
	return nil
}

// NewRecoveryGrant is what a signed recovery challenge earns.
type NewRecoveryGrant struct {
	AccountID      ids.ID
	RecoveryPublic []byte
	TokenHash      []byte
	Challenge      SpendChallenge
	CreatedMs      int64
	ExpiresMs      int64
}

type recoveryGrantRow struct {
	TokenHash []byte
	AccountID []byte
	ExpiresMs int64
}

// AccountByRecoveryKey finds the account a recovery public key belongs to.
func (d *DB) AccountByRecoveryKey(ctx context.Context, recoveryPublic []byte) (ids.ID, error) {
	b, err := d.b.q().getAccountIDByRecoveryPublic(ctx, recoveryPublic)
	if err != nil {
		return ids.ID{}, err
	}
	return ids.FromBytes(b)
}

// CreateRecoveryGrant spends the challenge and stores a grant, under the
// account's lock, and returns the wrapped recovery bundle. The recovery key
// must still be the account's: one replaced meanwhile earns nothing.
func (d *DB) CreateRecoveryGrant(ctx context.Context, g NewRecoveryGrant) ([]byte, error) {
	var bundle []byte
	err := d.b.writeTx(ctx, func(q queries) error {
		if _, err := q.getAccount(ctx, g.AccountID[:], true); err != nil {
			return err
		}
		cur, err := q.getRecoveryPublic(ctx, g.AccountID[:])
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(cur, g.RecoveryPublic) != 1 {
			return ErrNotFound
		}
		if err := g.Challenge.spend(ctx, q); err != nil {
			return err
		}
		if err := q.insertRecoveryGrant(ctx, g.TokenHash, g.AccountID[:], g.CreatedMs, g.ExpiresMs); err != nil {
			return err
		}
		bundle, err = q.getRecoveryBundle(ctx, g.AccountID[:])
		return err
	})
	return bundle, err
}

func checkGrant(r recoveryGrantRow, tokenHash []byte, nowMs int64) (ids.ID, error) {
	if subtle.ConstantTimeCompare(r.TokenHash, tokenHash) != 1 || nowMs >= r.ExpiresMs {
		return ids.ID{}, ErrSessionGone
	}
	return ids.FromBytes(r.AccountID)
}

// RecoveryGrant resolves a grant token's hash to its account.
func (d *DB) RecoveryGrant(ctx context.Context, tokenHash []byte, nowMs int64) (ids.ID, error) {
	r, err := d.b.q().getRecoveryGrant(ctx, tokenHash)
	if errors.Is(err, ErrNotFound) {
		return ids.ID{}, ErrSessionGone
	}
	if err != nil {
		return ids.ID{}, err
	}
	return checkGrant(r, tokenHash, nowMs)
}

// AppendLinkByGrant appends the add_device link of a recovering device. In
// one transaction holding the account's lock it re-checks the grant, verifies
// the link against the locked head (with no submitting device: the
// recovering one is not in the chain yet), refuses any other kind of link,
// stores it, and spends the grant. A retry of the stored link succeeds while
// the grant lasts.
func (d *DB) AppendLinkByGrant(ctx context.Context, accountID ids.ID, tokenHash []byte, nowMs int64, verify VerifyFunc) (*chain.Result, error) {
	var res *chain.Result
	err := d.changeTx(ctx, ids.ID{}, nowMs, func(t *txn) error {
		q := t.q
		ar, err := q.getAccount(ctx, accountID[:], true)
		if err != nil {
			return err
		}
		acct, err := toAccount(ar)
		if err != nil {
			return err
		}
		r, err := q.getRecoveryGrant(ctx, tokenHash)
		if errors.Is(err, ErrNotFound) {
			return ErrSessionGone
		}
		if err != nil {
			return err
		}
		granted, err := checkGrant(r, tokenHash, nowMs)
		if err != nil {
			return err
		}
		if granted != accountID {
			return ErrSessionGone
		}
		head := chain.Head{AccountID: accountID, Seq: acct.ChainSeq, Hash: acct.Head, AIK: acct.AIK, Epoch: acct.Epoch}
		res, err = verify(ctx, head, acct.Plan, &txLedger{q: q, account: accountID})
		if err != nil {
			return err
		}
		if res.Duplicate {
			return nil
		}
		if res.Link.Kind != chain.KindAddDevice {
			return ErrConflict
		}
		if err := t.storeLink(ctx, accountID, acct, res.Link, nil, nil); err != nil {
			return err
		}
		_, err = q.deleteRecoveryGrant(ctx, tokenHash)
		return err
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// ReplaceRecovery replaces the account's recovery key and wrapped bundle on
// behalf of a linked device. Under the account's lock it re-checks the
// session and device, requires oldPublic to be the key in force
// (ErrConflict), lets check verify the request under the AIK in force, and
// refuses a key another account has (ErrRecoveryInUse).
func (d *DB) ReplaceRecovery(ctx context.Context, accountID, deviceID ids.ID, sessionHash []byte, nowMs int64, oldPublic, newPublic, bundle []byte, check func(aik []byte) error) error {
	return d.b.writeTx(ctx, func(q queries) error {
		ar, err := q.getAccount(ctx, accountID[:], true)
		if err != nil {
			return err
		}
		if err := checkSubmitter(ctx, q, accountID, deviceID, sessionHash, nowMs); err != nil {
			return err
		}
		cur, err := q.getRecoveryPublic(ctx, accountID[:])
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(cur, oldPublic) != 1 {
			return ErrConflict
		}
		if err := check(ar.AIK); err != nil {
			return err
		}
		if other, err := q.getAccountIDByRecoveryPublic(ctx, newPublic); err == nil {
			if string(other) != string(accountID[:]) {
				return ErrRecoveryInUse
			}
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		n, err := q.replaceRecovery(ctx, accountID[:], oldPublic, newPublic, bundle)
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrConflict
		}
		return nil
	})
}

// DeleteAccount deletes an account and everything it holds, on behalf of one
// of its devices, spending the signed challenge in the same transaction.
func (d *DB) DeleteAccount(ctx context.Context, accountID, deviceID ids.ID, sessionHash []byte, nowMs int64, c SpendChallenge) error {
	by := Actor{Account: accountID, Device: deviceID, SessionHash: sessionHash, NowMs: nowMs}
	return d.actorTx(ctx, by, nil, func(t *txn, _ map[ids.ID]Account) error {
		if err := c.spend(ctx, t.q); err != nil {
			return err
		}
		return t.deleteAccount(ctx, accountID)
	})
}

// deleteAccount deletes a locked account. Its usernames stay held, naming no
// account, and the groups and mail it shares with others are settled first;
// everything else goes by cascade.
func (t *txn) deleteAccount(ctx context.Context, account ids.ID) error {
	if err := t.leave(ctx, account); err != nil {
		return err
	}
	n, err := t.q.deleteAccount(ctx, account[:])
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}

// DeleteExpiredRecoveryGrants removes grants past their life.
func (d *DB) DeleteExpiredRecoveryGrants(ctx context.Context, nowMs int64) (int64, error) {
	return d.b.q().deleteExpiredRecoveryGrants(ctx, nowMs)
}

// NoDeviceLimit is the device limit a recovering device's link is checked
// against: recovery is always possible, like removal, because the devices
// it replaces are usually lost but still in the chain. The account is then
// over its limit until the person removes them, and the new device is
// read-only for sync until then (spec/v1/recovery.md).
const NoDeviceLimit = math.MaxInt32
