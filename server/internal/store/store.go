// Package store is the server's database access: SQLite (WAL) for a single
// server, PostgreSQL when database_url is set (docs/server.md section 3).
//
// Every query is generated with sqlc from internal/store/sqlite/queries.sql
// and internal/store/postgres/queries.sql; there is no string-built SQL. The
// two dialects share the transactional logic in this file through the small
// queries interface, which each dialect's adapter maps onto its generated
// code.
//
// Transactions that change an account's chain, devices or sessions take the
// account's lock first (PostgreSQL: SELECT ... FOR UPDATE; SQLite: every write
// transaction is BEGIN IMMEDIATE), so a session can never be created for a
// device after the transaction that removed it commits.
package store

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"math"
	"time"

	"github.com/Ivorisnoob/koda-cloud/server/internal/chain"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
)

// Errors returned by the store.
var (
	ErrNotFound      = errors.New("store: not found")
	ErrConflict      = errors.New("store: conflict")
	ErrAccountExists = errors.New("store: account exists")
	ErrDeviceRemoved = errors.New("store: device removed")
	ErrReplay        = errors.New("store: challenge already used")
	ErrBadCode       = errors.New("store: registration code not valid")
	ErrTooNew        = errors.New("store: database is newer than this server")
	ErrTooOld        = errors.New("store: database is older than this program, and only the server upgrades it")
	ErrSessionGone   = errors.New("store: session ended")
	ErrExpired       = errors.New("store: challenge expired")
)

// Account is an account's row.
type Account struct {
	ID        ids.ID
	CreatedMs int64
	Plan      string // empty: the default plan
	AIK       []byte
	ChainSeq  uint64
	Head      chain.Hash
	Epoch     uint64
	BlobBytes int64
	// SyncBytes is the op and snapshot ciphertext the account holds.
	SyncBytes int64
}

// Device is a device's row.
type Device struct {
	ID        ids.ID
	AccountID ids.ID
	DSK       []byte
	DXK       []byte
	AddedSeq  uint64
	Removed   bool
}

// Session is a session's row, with its device's state.
type Session struct {
	TokenHash     []byte
	AccountID     ids.ID
	DeviceID      ids.ID
	ExpiresMs     int64
	DeviceRemoved bool
}

// StoredLink is a chain link as stored.
type StoredLink struct {
	Seq       uint64
	Payload   []byte
	Signature []byte
}

// NewAccount is what creating an account writes.
type NewAccount struct {
	Genesis        *chain.Link
	RecoveryPublic []byte
	RecoveryBundle []byte
	// CodeHash is the SHA-256 of a registration code, consumed in the
	// same transaction; nil when registration is open.
	CodeHash []byte
	NowMs    int64
}

// NewSession is what creating a session writes.
type NewSession struct {
	TokenHash []byte
	NonceHash []byte
	// AcceptUntilMs is the last moment the challenge may be spent; it is
	// checked again under the account lock, against Now.
	AcceptUntilMs int64
	// NonceExpiresMs is how long the spent nonce is kept: past AcceptUntilMs
	// by more than any request can wait, so it is never deleted while a
	// request holding it could still commit.
	NonceExpiresMs int64
	Now            func() int64
	AccountID      ids.ID
	DeviceID       ids.ID
	CreatedMs      int64
	ExpiresMs      int64
}

// Rows the adapters return.
type accountRow struct {
	ID        []byte
	CreatedMs int64
	Plan      string
	AIK       []byte
	ChainSeq  int64
	Head      []byte
	Epoch     int64
	BlobBytes int64
	SyncBytes int64
}

type deviceRow struct {
	DeviceID  []byte
	AccountID []byte
	DSK       []byte
	DXK       []byte
	AddedSeq  int64
	Removed   bool
}

type sessionRow struct {
	TokenHash []byte
	AccountID []byte
	DeviceID  []byte
	ExpiresMs int64
	Removed   bool
}

type linkRow struct {
	Seq       int64
	Payload   []byte
	Signature []byte
}

// sightingRow is an active device and when it last opened a session (0:
// never).
type sightingRow struct {
	DeviceID   []byte
	LastSeenMs int64
}

// queries is every query, in dialect-neutral types. A missing row is
// reported as ErrNotFound.
type queries interface {
	execMigration(ctx context.Context, sql string) error
	migrationLock(ctx context.Context) error
	schemaVersion(ctx context.Context) (int64, error)
	recordMigration(ctx context.Context, version, appliedMs int64) error

	insertSecretIfAbsent(ctx context.Context, name string, value []byte, createdMs int64) error
	getSecret(ctx context.Context, name string) ([]byte, error)

	insertAccount(ctx context.Context, id, aik, recoveryPublic, recoveryBundle, head []byte, createdMs int64) error
	getAccount(ctx context.Context, id []byte, lock bool) (accountRow, error)
	updateAccountHead(ctx context.Context, id []byte, oldSeq, newSeq int64, newHash []byte, newEpoch int64, newAIK []byte) (int64, error)
	updateRecoveryBundle(ctx context.Context, id, bundle []byte) (int64, error)
	getRecoveryBundle(ctx context.Context, id []byte) ([]byte, error)

	insertAccountKey(ctx context.Context, accountID []byte, fromSeq int64, aik []byte) error
	countAccountKeysWithAIK(ctx context.Context, accountID, aik []byte) (int64, error)
	getSignerAIK(ctx context.Context, accountID []byte, seq int64) ([]byte, error)

	insertChainLink(ctx context.Context, accountID []byte, seq int64, hash, payload, signature []byte, receivedMs int64) error
	getLinkHash(ctx context.Context, accountID []byte, seq int64) ([]byte, error)
	listChainLinks(ctx context.Context, accountID []byte, fromSeq, toSeq int64, maxRows int32) ([]linkRow, error)

	insertDevice(ctx context.Context, deviceID, accountID, dsk, dxk []byte, addedSeq, addedMs int64) error
	getDevice(ctx context.Context, deviceID []byte) (deviceRow, error)
	countDevicesWithDSK(ctx context.Context, dsk []byte) (int64, error)
	countDevicesWithDXK(ctx context.Context, dxk []byte) (int64, error)
	listActiveDevices(ctx context.Context, accountID []byte) ([][]byte, error)
	listActiveDeviceSightings(ctx context.Context, accountID []byte) ([]sightingRow, error)
	markDeviceRemoved(ctx context.Context, deviceID, accountID []byte, removedSeq, removedMs int64) (int64, error)
	touchDevice(ctx context.Context, deviceID []byte, ms int64) error

	insertUsedChallenge(ctx context.Context, nonceHash []byte, expiresMs int64) (int64, error)
	insertSession(ctx context.Context, tokenHash, accountID, deviceID []byte, createdMs, expiresMs int64) error
	getSession(ctx context.Context, tokenHash []byte) (sessionRow, error)
	deleteSession(ctx context.Context, tokenHash []byte) error
	deleteDeviceSessions(ctx context.Context, deviceID []byte) error
	deleteExpiredSessions(ctx context.Context, nowMs int64) (int64, error)
	deleteExpiredChallenges(ctx context.Context, nowMs int64) (int64, error)

	insertRegistrationCode(ctx context.Context, hash []byte, createdMs, expiresMs int64) error
	getRegistrationCode(ctx context.Context, hash []byte, nowMs int64) ([]byte, error)
	useRegistrationCode(ctx context.Context, hash []byte, nowMs int64) (int64, error)

	insertMailbox(ctx context.Context, id, codeHash, token1Hash []byte, createdMs, expiresMs int64) error
	getMailbox(ctx context.Context, id []byte, nowMs int64) (mailboxRow, error)
	lockMailbox(ctx context.Context, id []byte, nowMs int64) (mailboxRow, error)
	getMailboxByCode(ctx context.Context, codeHash []byte, nowMs int64) ([]byte, error)
	setMailboxPeer(ctx context.Context, id, token2Hash []byte, nowMs int64) (int64, error)
	addMailboxMessage(ctx context.Context, id []byte, oldMessages, size int64) (int64, error)
	insertMailboxMessage(ctx context.Context, mailboxID []byte, n int64, sender int, senderSeq int64, body []byte, createdMs int64) error
	countSenderMessages(ctx context.Context, mailboxID []byte, sender int) (int64, error)
	getSenderMessage(ctx context.Context, mailboxID []byte, sender int, senderSeq int64) (peerMessageRow, error)
	listPeerMessages(ctx context.Context, mailboxID []byte, sender int, afterN int64) ([]peerMessageRow, error)
	deleteMailbox(ctx context.Context, id []byte) (int64, error)
	deleteExpiredMailboxes(ctx context.Context, nowMs int64) (int64, error)

	getOpPos(ctx context.Context, accountID []byte) (int64, error)
	setOpPos(ctx context.Context, accountID []byte, oldPos, newPos int64) (int64, error)
	getFeedHead(ctx context.Context, accountID, deviceID []byte, collection string) (int64, error)
	setFeedHead(ctx context.Context, accountID, deviceID []byte, collection string, head int64) error
	// insertOps stores ops at the positions from firstPos on.
	insertOps(ctx context.Context, accountID, deviceID []byte, firstPos int64, ops []NewOp, receivedMs int64) error
	// sameOps answers the numbers of the ops that are stored exactly so.
	sameOps(ctx context.Context, accountID, deviceID []byte, ops []opRef) ([]int64, error)
	listOpsAfter(ctx context.Context, accountID []byte, afterPos, toPos int64, reader []byte, maxRows int32) ([]opRow, error)
	upsertAck(ctx context.Context, accountID, deviceID, feedDeviceID []byte, collection string, seq, updatedMs int64) error
	listAcks(ctx context.Context, accountID, deviceID []byte) ([]ackRow, error)
	addSyncBytes(ctx context.Context, accountID []byte, delta int64) (int64, error)

	insertSnapshot(ctx context.Context, id, accountID, deviceID []byte, collection string, epoch, size, parts, createdMs, expiresMs int64) error
	insertSnapshotHead(ctx context.Context, snapshotID, feedDeviceID []byte, seq int64) error
	getSnapshot(ctx context.Context, id, accountID []byte) (snapshotRow, error)
	listSnapshots(ctx context.Context, accountID []byte) ([]snapshotRow, error)
	listSnapshotHeads(ctx context.Context, snapshotID []byte) ([]headRow, error)
	insertSnapshotPart(ctx context.Context, snapshotID []byte, n int64, data []byte) error
	getSnapshotPart(ctx context.Context, snapshotID []byte, n int64) ([]byte, error)
	advanceSnapshot(ctx context.Context, id []byte, oldPartsDone, size int64, completedMs *int64) (int64, error)
	deleteSnapshot(ctx context.Context, id []byte) (int64, error)
	listFeeds(ctx context.Context, accountID []byte) ([]feedRow, error)
	listAccountAcks(ctx context.Context, accountID []byte) ([]accountAckRow, error)
	sumOpBytesUpTo(ctx context.Context, accountID, deviceID []byte, collection string, maxSeq int64) (int64, error)
	deleteOpsUpTo(ctx context.Context, accountID, deviceID []byte, collection string, maxSeq int64) (int64, error)
	listAccountIDs(ctx context.Context, after []byte, maxRows int32) ([][]byte, error)

	getAccountIDByRecoveryPublic(ctx context.Context, recoveryPublic []byte) ([]byte, error)
	getRecoveryPublic(ctx context.Context, accountID []byte) ([]byte, error)
	replaceRecovery(ctx context.Context, accountID, oldPublic, newPublic, bundle []byte) (int64, error)
	insertRecoveryGrant(ctx context.Context, tokenHash, accountID []byte, createdMs, expiresMs int64) error
	getRecoveryGrant(ctx context.Context, tokenHash []byte) (recoveryGrantRow, error)
	deleteRecoveryGrant(ctx context.Context, tokenHash []byte) (int64, error)
	deleteExpiredRecoveryGrants(ctx context.Context, nowMs int64) (int64, error)
	deleteAccount(ctx context.Context, accountID []byte) (int64, error)

	insertKeyUpdate(ctx context.Context, accountID []byte, seq int64, deviceID, sealed []byte) error
	listKeyUpdates(ctx context.Context, accountID, deviceID []byte, afterSeq int64, maxRows int32) ([]keyUpdateRow, error)
	deleteDeviceKeyUpdates(ctx context.Context, accountID, deviceID []byte) error

	friendsQueries
	mailQueries
	groupsQueries
	adminQueries
}

// rollbackTimeout bounds the rollback of a failed or panicking transaction,
// which runs even after the request's context is gone.
const rollbackTimeout = 5 * time.Second

// backend is one dialect.
type backend interface {
	q() queries
	writeTx(ctx context.Context, fn func(queries) error) error
	isUnique(err error) bool
	ping(ctx context.Context) error
	close() error
	dialect() string
}

// DB is the store.
type DB struct {
	b backend
	// watch, if set, hears of every Change.
	watch func(Change)
}

// Dialect names the database in use: "sqlite" or "postgres".
func (d *DB) Dialect() string { return d.b.dialect() }

// Ping checks the database answers.
func (d *DB) Ping(ctx context.Context) error { return d.b.ping(ctx) }

// Close closes the database.
func (d *DB) Close() error { return d.b.close() }

// toInt64 converts a protocol counter. Every counter the store sees has been
// checked against a stored one (a head plus one), so the conversion cannot
// fail for data that reached it; the check is a backstop.
func toInt64(v uint64) (int64, error) {
	if v > math.MaxInt64 {
		return 0, ErrConflict
	}
	return int64(v), nil
}

func toAccount(r accountRow) (Account, error) {
	id, err := ids.FromBytes(r.ID)
	if err != nil {
		return Account{}, err
	}
	a := Account{ID: id, CreatedMs: r.CreatedMs, Plan: r.Plan, AIK: r.AIK,
		ChainSeq: uint64(r.ChainSeq), Epoch: uint64(r.Epoch), BlobBytes: r.BlobBytes, SyncBytes: r.SyncBytes}
	copy(a.Head[:], r.Head)
	return a, nil
}

func toDevice(r deviceRow) (Device, error) {
	id, err := ids.FromBytes(r.DeviceID)
	if err != nil {
		return Device{}, err
	}
	acct, err := ids.FromBytes(r.AccountID)
	if err != nil {
		return Device{}, err
	}
	return Device{ID: id, AccountID: acct, DSK: r.DSK, DXK: r.DXK, AddedSeq: uint64(r.AddedSeq), Removed: r.Removed}, nil
}

// SecretSize is the size of generated server secrets.
const SecretSize = 32

// Secret returns the named server secret, creating it on first use. Two
// servers sharing one database agree on it: the first insert wins.
func (d *DB) Secret(ctx context.Context, name string) ([]byte, error) {
	v, err := d.b.q().getSecret(ctx, name)
	if err == nil {
		return v, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	fresh := make([]byte, SecretSize)
	rand.Read(fresh)
	if err := d.b.q().insertSecretIfAbsent(ctx, name, fresh, time.Now().UnixMilli()); err != nil {
		return nil, err
	}
	return d.b.q().getSecret(ctx, name)
}

// CreateAccount writes a new account with its genesis link and first device.
func (d *DB) CreateAccount(ctx context.Context, a NewAccount) error {
	g := a.Genesis
	return d.b.writeTx(ctx, func(q queries) error {
		if a.CodeHash != nil {
			stored, err := q.getRegistrationCode(ctx, a.CodeHash, a.NowMs)
			if errors.Is(err, ErrNotFound) {
				return ErrBadCode
			}
			if err != nil {
				return err
			}
			if subtle.ConstantTimeCompare(stored, a.CodeHash) != 1 {
				return ErrBadCode
			}
			n, err := q.useRegistrationCode(ctx, a.CodeHash, a.NowMs)
			if err != nil {
				return err
			}
			if n != 1 {
				return ErrBadCode
			}
		}
		if _, err := q.getAccountIDByRecoveryPublic(ctx, a.RecoveryPublic); err == nil {
			return ErrRecoveryInUse
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		err := q.insertAccount(ctx, g.AccountID[:], g.AIK, a.RecoveryPublic, a.RecoveryBundle, g.Hash[:], a.NowMs)
		if d.b.isUnique(err) {
			return ErrAccountExists
		}
		if err != nil {
			return err
		}
		if err := q.insertChainLink(ctx, g.AccountID[:], 0, g.Hash[:], g.Payload, g.Signature, a.NowMs); err != nil {
			return err
		}
		if err := q.insertAccountKey(ctx, g.AccountID[:], 0, g.AIK); err != nil {
			return err
		}
		err = q.insertDevice(ctx, g.Device.ID[:], g.AccountID[:], g.Device.DSK, g.Device.DXK, 0, a.NowMs)
		if d.b.isUnique(err) {
			return ErrConflict
		}
		return err
	})
}

// Account returns an account.
func (d *DB) Account(ctx context.Context, id ids.ID) (Account, error) {
	r, err := d.b.q().getAccount(ctx, id[:], false)
	if err != nil {
		return Account{}, err
	}
	return toAccount(r)
}

// RecoveryBundle returns an account's wrapped recovery bundle, as last
// replaced.
func (d *DB) RecoveryBundle(ctx context.Context, id ids.ID) ([]byte, error) {
	return d.b.q().getRecoveryBundle(ctx, id[:])
}

// Device returns a device.
func (d *DB) Device(ctx context.Context, id ids.ID) (Device, error) {
	r, err := d.b.q().getDevice(ctx, id[:])
	if err != nil {
		return Device{}, err
	}
	return toDevice(r)
}

// ActiveDevices lists an account's active devices in the order they were
// added.
func (d *DB) ActiveDevices(ctx context.Context, accountID ids.ID) ([]ids.ID, error) {
	rows, err := d.b.q().listActiveDevices(ctx, accountID[:])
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

// Sighting is an active device and when it last opened a session.
type Sighting struct {
	ID         ids.ID
	LastSeenMs int64 // 0 when never
}

// DeviceSightings lists an account's active devices in the order they were
// added, as ActiveDevices does, with when each last opened a session.
func (d *DB) DeviceSightings(ctx context.Context, accountID ids.ID) ([]Sighting, error) {
	rows, err := d.b.q().listActiveDeviceSightings(ctx, accountID[:])
	if err != nil {
		return nil, err
	}
	out := make([]Sighting, 0, len(rows))
	for _, r := range rows {
		id, err := ids.FromBytes(r.DeviceID)
		if err != nil {
			return nil, err
		}
		out = append(out, Sighting{ID: id, LastSeenMs: r.LastSeenMs})
	}
	return out, nil
}

// Links lists an account's links with from <= seq <= to, at most limit of
// them. Bounding by to lets a caller page up to a head it read first, so the
// page never runs past the head it reports.
func (d *DB) Links(ctx context.Context, accountID ids.ID, from, to uint64, limit int) ([]StoredLink, error) {
	if from > math.MaxInt64 || from > to || limit <= 0 || limit > math.MaxInt32 {
		return nil, nil
	}
	if to > math.MaxInt64 {
		to = math.MaxInt64
	}
	rows, err := d.b.q().listChainLinks(ctx, accountID[:], int64(from), int64(to), int32(limit))
	if err != nil {
		return nil, err
	}
	out := make([]StoredLink, len(rows))
	for i, r := range rows {
		out[i] = StoredLink{Seq: uint64(r.Seq), Payload: r.Payload, Signature: r.Signature}
	}
	return out, nil
}

// VerifyFunc checks a link inside the append transaction.
type VerifyFunc func(ctx context.Context, head chain.Head, plan string, led chain.Ledger) (*chain.Result, error)

// AppendLink appends a link to an account's chain. Inside one transaction it
// locks the account, checks that the session that authorized the request
// still exists and has not expired, checks that the submitting device is
// still active in the account, calls verify with the locked head, and writes
// the accepted link and its effects. A removal deletes the removed device's
// sessions and puts the new AIK in force in the same transaction.
//
// recoveryBundle, when not empty, replaces the account's wrapped recovery
// bundle in the same transaction. Only a link that changes the secrets the
// bundle holds (chain.ChangesSecrets) may carry one; verify enforces which
// links must. keyUpdates are stored with such a link and must name exactly
// the devices active after it (ErrKeyUpdates); any other link takes none.
// A retry of a stored link ignores both.
func (d *DB) AppendLink(ctx context.Context, accountID, submitter ids.ID, sessionHash []byte, nowMs int64, recoveryBundle []byte, keyUpdates []KeyUpdate, verify VerifyFunc) (*chain.Result, error) {
	var res *chain.Result
	err := d.changeTx(ctx, submitter, nowMs, func(t *txn) error {
		q := t.q
		ar, err := q.getAccount(ctx, accountID[:], true)
		if err != nil {
			return err
		}
		acct, err := toAccount(ar)
		if err != nil {
			return err
		}
		if err := checkSubmitter(ctx, q, accountID, submitter, sessionHash, nowMs); err != nil {
			return err
		}
		head := chain.Head{AccountID: accountID, Seq: acct.ChainSeq, Hash: acct.Head, AIK: acct.AIK, Epoch: acct.Epoch, Submitter: submitter}
		res, err = verify(ctx, head, acct.Plan, &txLedger{q: q, account: accountID})
		if err != nil {
			return err
		}
		if res.Duplicate {
			return nil
		}
		return t.storeLink(ctx, accountID, acct, res.Link, recoveryBundle, keyUpdates)
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// storeLink writes an accepted link and its effects, inside the transaction
// that verified it under the account's lock: a new device, a removal with its
// sessions, mail and groups and the new AIK, a replaced recovery bundle, and
// the new head.
//
// recoveryBundle, when not empty, replaces the account's wrapped recovery
// bundle. Only a link that changes the secrets the bundle holds
// (chain.ChangesSecrets) may carry one, and such a link stores its key
// updates, which must name exactly the devices active after it.
func (t *txn) storeLink(ctx context.Context, accountID ids.ID, acct Account, l *chain.Link, recoveryBundle []byte, keyUpdates []KeyUpdate) error {
	d, q, nowMs := t.d, t.q, t.nowMs
	seq, err := toInt64(l.Seq)
	if err != nil {
		return err
	}
	err = q.insertChainLink(ctx, accountID[:], seq, l.Hash[:], l.Payload, l.Signature, nowMs)
	if d.b.isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	// Before the removal below, so the devices active now are the ones
	// the updates are checked against.
	if err := storeKeyUpdates(ctx, q, accountID, l, seq, keyUpdates); err != nil {
		return err
	}
	switch l.Kind {
	case chain.KindAddDevice:
		err := q.insertDevice(ctx, l.Device.ID[:], accountID[:], l.Device.DSK, l.Device.DXK, seq, nowMs)
		if d.b.isUnique(err) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
	case chain.KindRemoveDevice:
		n, err := q.markDeviceRemoved(ctx, l.TargetDevice[:], accountID[:], seq, nowMs)
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrConflict
		}
		if err := q.deleteDeviceSessions(ctx, l.TargetDevice[:]); err != nil {
			return err
		}
		// A removed device fetches nothing more; its updates go with it.
		if err := q.deleteDeviceKeyUpdates(ctx, accountID[:], l.TargetDevice[:]); err != nil {
			return err
		}
		if err := t.dropDevice(ctx, accountID, l.TargetDevice); err != nil {
			return err
		}
		// Every link after this one is signed by the new AIK. The
		// unique key on (account, aik) is the backstop for the
		// verifier's refusal of a key used before.
		if seq == math.MaxInt64 {
			return ErrConflict
		}
		err = q.insertAccountKey(ctx, accountID[:], seq+1, l.NewAIK)
		if d.b.isUnique(err) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
	}
	if len(recoveryBundle) > 0 {
		if !chain.ChangesSecrets(l.Kind) {
			return ErrConflict
		}
		n, err := q.updateRecoveryBundle(ctx, accountID[:], recoveryBundle)
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrConflict
		}
	}
	aik := acct.AIK
	if l.NewAIK != nil {
		aik = l.NewAIK
	}
	epoch := acct.Epoch
	if l.NewEpoch != 0 {
		epoch = l.NewEpoch
	}
	newEpoch, err := toInt64(epoch)
	if err != nil {
		return err
	}
	n, err := q.updateAccountHead(ctx, accountID[:], int64(acct.ChainSeq), seq, l.Hash[:], newEpoch, aik)
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	// Friends keep the account's devices in their groups and seal letters
	// to them, so they follow its chain.
	return t.tellFriends(ctx, accountID)
}

// checkSubmitter runs inside a transaction that holds the account's lock. A
// request that waited for the lock may have outlived its session (logout,
// expiry or removal while it queued), so the session must still exist,
// unexpired, for this device and account, and the device must still be
// active in the account.
func checkSubmitter(ctx context.Context, q queries, accountID, submitter ids.ID, sessionHash []byte, nowMs int64) error {
	sr, err := q.getSession(ctx, sessionHash)
	if errors.Is(err, ErrNotFound) {
		return ErrSessionGone
	}
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(sr.TokenHash, sessionHash) != 1 || nowMs >= sr.ExpiresMs ||
		string(sr.DeviceID) != string(submitter[:]) || string(sr.AccountID) != string(accountID[:]) {
		return ErrSessionGone
	}
	dr, err := q.getDevice(ctx, submitter[:])
	if errors.Is(err, ErrNotFound) {
		return ErrDeviceRemoved
	}
	if err != nil {
		return err
	}
	dev, err := toDevice(dr)
	if err != nil {
		return err
	}
	if dev.Removed || dev.AccountID != accountID {
		return ErrDeviceRemoved
	}
	return nil
}

// txLedger answers chain.Ledger from inside the append transaction.
type txLedger struct {
	q       queries
	account ids.ID
}

func (l *txLedger) Device(ctx context.Context, id ids.ID) (chain.DeviceState, bool, error) {
	r, err := l.q.getDevice(ctx, id[:])
	if errors.Is(err, ErrNotFound) {
		return chain.DeviceUnknown, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	same := string(r.AccountID) == string(l.account[:])
	if r.Removed {
		return chain.DeviceRemoved, same, nil
	}
	return chain.DeviceActive, same, nil
}

func (l *txLedger) DSKInUse(ctx context.Context, dsk []byte) (bool, error) {
	n, err := l.q.countDevicesWithDSK(ctx, dsk)
	return n > 0, err
}

func (l *txLedger) DXKInUse(ctx context.Context, dxk []byte) (bool, error) {
	n, err := l.q.countDevicesWithDXK(ctx, dxk)
	return n > 0, err
}

func (l *txLedger) ActiveDevices(ctx context.Context) (int, error) {
	rows, err := l.q.listActiveDevices(ctx, l.account[:])
	return len(rows), err
}

func (l *txLedger) LinkHash(ctx context.Context, seq uint64) (chain.Hash, bool, error) {
	var h chain.Hash
	s, err := toInt64(seq)
	if err != nil {
		return h, false, nil
	}
	b, err := l.q.getLinkHash(ctx, l.account[:], s)
	if errors.Is(err, ErrNotFound) {
		return h, false, nil
	}
	if err != nil {
		return h, false, err
	}
	copy(h[:], b)
	return h, true, nil
}

func (l *txLedger) AIKUsed(ctx context.Context, aik []byte) (bool, error) {
	n, err := l.q.countAccountKeysWithAIK(ctx, l.account[:], aik)
	return n > 0, err
}

func (l *txLedger) SignerAIK(ctx context.Context, seq uint64) ([]byte, bool, error) {
	s, err := toInt64(seq)
	if err != nil {
		return nil, false, nil
	}
	aik, err := l.q.getSignerAIK(ctx, l.account[:], s)
	if errors.Is(err, ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return aik, true, nil
}

// CreateSession records a used challenge and a new session in one
// transaction, under the account lock, after re-checking the device is
// active.
func (d *DB) CreateSession(ctx context.Context, s NewSession) error {
	return d.b.writeTx(ctx, func(q queries) error {
		if _, err := q.getAccount(ctx, s.AccountID[:], true); err != nil {
			return err
		}
		dr, err := q.getDevice(ctx, s.DeviceID[:])
		if err != nil {
			return err
		}
		if string(dr.AccountID) != string(s.AccountID[:]) {
			return ErrNotFound
		}
		if dr.Removed {
			return ErrDeviceRemoved
		}
		if s.Now() > s.AcceptUntilMs {
			return ErrExpired
		}
		n, err := q.insertUsedChallenge(ctx, s.NonceHash, s.NonceExpiresMs)
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrReplay
		}
		if err := q.insertSession(ctx, s.TokenHash, s.AccountID[:], s.DeviceID[:], s.CreatedMs, s.ExpiresMs); err != nil {
			return err
		}
		return q.touchDevice(ctx, s.DeviceID[:], s.CreatedMs)
	})
}

// Session looks a session up by token hash.
func (d *DB) Session(ctx context.Context, tokenHash []byte) (Session, error) {
	r, err := d.b.q().getSession(ctx, tokenHash)
	if err != nil {
		return Session{}, err
	}
	acct, err := ids.FromBytes(r.AccountID)
	if err != nil {
		return Session{}, err
	}
	dev, err := ids.FromBytes(r.DeviceID)
	if err != nil {
		return Session{}, err
	}
	return Session{TokenHash: r.TokenHash, AccountID: acct, DeviceID: dev, ExpiresMs: r.ExpiresMs, DeviceRemoved: r.Removed}, nil
}

// DeleteSession revokes a session.
func (d *DB) DeleteSession(ctx context.Context, tokenHash []byte) error {
	return d.b.q().deleteSession(ctx, tokenHash)
}

// DeleteExpired removes expired sessions and used challenges.
func (d *DB) DeleteExpired(ctx context.Context, nowMs int64) (sessions, challenges int64, err error) {
	sessions, err = d.b.q().deleteExpiredSessions(ctx, nowMs)
	if err != nil {
		return 0, 0, err
	}
	challenges, err = d.b.q().deleteExpiredChallenges(ctx, nowMs)
	return sessions, challenges, err
}

// CreateRegistrationCode stores the hash of a registration code.
func (d *DB) CreateRegistrationCode(ctx context.Context, hash []byte, createdMs, expiresMs int64) error {
	return d.b.q().insertRegistrationCode(ctx, hash, createdMs, expiresMs)
}
