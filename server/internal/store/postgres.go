package store

import (
	"context"
	"errors"
	"hash/crc32"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Ivorisnoob/koda-cloud/server/internal/store/postgres/pgdb"
	"github.com/Ivorisnoob/koda-cloud/server/migrations"
)

// OpenPostgres connects to PostgreSQL and runs the migrations.
func OpenPostgres(ctx context.Context, databaseURL string, opts ...Option) (*DB, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		// pgx's parse errors can quote the URL, password included.
		return nil, errors.New("database_url: cannot be parsed")
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	b := &pgBackend{pool: pool}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	if _, err := migrate(ctx, b, migrations.Postgres, "postgres", opts); err != nil {
		pool.Close()
		return nil, err
	}
	return &DB{b: b}, nil
}

type pgBackend struct {
	pool *pgxpool.Pool
}

func (b *pgBackend) dialect() string { return "postgres" }

func (b *pgBackend) q() queries { return pgQueries{q: pgdb.New(b.pool), ex: b.pool} }

func (b *pgBackend) writeTx(ctx context.Context, fn func(queries) error) error {
	tx, err := b.pool.Begin(ctx)
	if err != nil {
		return err
	}
	// Runs on error and on panic, with its own deadline so a cancelled
	// request still releases the connection and the account lock. After
	// Commit it is a no-op.
	defer func() {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
		defer cancel()
		tx.Rollback(rctx)
	}()
	if err := fn(pgQueries{q: pgdb.New(tx), ex: tx}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (b *pgBackend) isUnique(err error) bool {
	var e *pgconn.PgError
	return errors.As(err, &e) && e.Code == "23505"
}

func (b *pgBackend) ping(ctx context.Context) error { return b.pool.Ping(ctx) }

func (b *pgBackend) close() error {
	b.pool.Close()
	return nil
}

type pgExecer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

type pgQueries struct {
	q  *pgdb.Queries
	ex pgExecer
}

func pgNotFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func pgInt8(v int64) pgtype.Int8 { return pgtype.Int8{Int64: v, Valid: true} }

func pgInt8Ptr(v *int64) pgtype.Int8 {
	if v == nil {
		return pgtype.Int8{}
	}
	return pgInt8(*v)
}

func pgIntPtr(v pgtype.Int8) *int64 {
	if !v.Valid {
		return nil
	}
	return &v.Int64
}

// migrationLockKey is a fixed advisory-lock key so two servers starting
// against one database migrate one at a time.
var migrationLockKey = int64(crc32.ChecksumIEEE([]byte("koda-cloud/migrations")))

// execMigration runs one embedded migration file; see sqliteQueries.
func (p pgQueries) execMigration(ctx context.Context, sql string) error {
	_, err := p.ex.Exec(ctx, sql)
	return err
}

func (p pgQueries) migrationLock(ctx context.Context) error {
	return p.q.MigrationLock(ctx, migrationLockKey)
}

func (p pgQueries) schemaVersion(ctx context.Context) (int64, error) { return p.q.SchemaVersion(ctx) }

func (p pgQueries) recordMigration(ctx context.Context, version, appliedMs int64) error {
	return p.q.RecordMigration(ctx, pgdb.RecordMigrationParams{Version: version, AppliedMs: appliedMs})
}

func (p pgQueries) insertSecretIfAbsent(ctx context.Context, name string, value []byte, createdMs int64) error {
	return p.q.InsertSecretIfAbsent(ctx, pgdb.InsertSecretIfAbsentParams{Name: name, Value: value, CreatedMs: createdMs})
}

func (p pgQueries) getSecret(ctx context.Context, name string) ([]byte, error) {
	v, err := p.q.GetSecret(ctx, name)
	return v, pgNotFound(err)
}

func (p pgQueries) insertAccount(ctx context.Context, id, aik, recoveryPublic, recoveryBundle, head []byte, createdMs int64) error {
	return p.q.InsertAccount(ctx, pgdb.InsertAccountParams{
		ID: id, CreatedMs: createdMs, AikPublic: aik, RecoveryPublic: recoveryPublic,
		RecoveryBundle: recoveryBundle, ChainHeadHash: head,
	})
}

func (p pgQueries) getAccount(ctx context.Context, id []byte, lock bool) (accountRow, error) {
	if lock {
		r, err := p.q.LockAccount(ctx, id)
		if err != nil {
			return accountRow{}, pgNotFound(err)
		}
		return accountRow{r.ID, r.CreatedMs, r.Plan.String, r.AikPublic, r.ChainSeq, r.ChainHeadHash, r.Epoch, r.BlobBytes, r.SyncBytes}, nil
	}
	r, err := p.q.GetAccount(ctx, id)
	if err != nil {
		return accountRow{}, pgNotFound(err)
	}
	return accountRow{r.ID, r.CreatedMs, r.Plan.String, r.AikPublic, r.ChainSeq, r.ChainHeadHash, r.Epoch, r.BlobBytes, r.SyncBytes}, nil
}

func (p pgQueries) updateAccountHead(ctx context.Context, id []byte, oldSeq, newSeq int64, newHash []byte, newEpoch int64, newAIK []byte) (int64, error) {
	return p.q.UpdateAccountHead(ctx, pgdb.UpdateAccountHeadParams{NewSeq: newSeq, NewHash: newHash, NewEpoch: newEpoch, NewAik: newAIK, ID: id, OldSeq: oldSeq})
}

func (p pgQueries) updateRecoveryBundle(ctx context.Context, id, bundle []byte) (int64, error) {
	return p.q.UpdateRecoveryBundle(ctx, pgdb.UpdateRecoveryBundleParams{RecoveryBundle: bundle, ID: id})
}

func (p pgQueries) getRecoveryBundle(ctx context.Context, id []byte) ([]byte, error) {
	v, err := p.q.GetRecoveryBundle(ctx, id)
	return v, pgNotFound(err)
}

func (p pgQueries) insertAccountKey(ctx context.Context, accountID []byte, fromSeq int64, aik []byte) error {
	return p.q.InsertAccountKey(ctx, pgdb.InsertAccountKeyParams{AccountID: accountID, FromSeq: fromSeq, AikPublic: aik})
}

func (p pgQueries) countAccountKeysWithAIK(ctx context.Context, accountID, aik []byte) (int64, error) {
	return p.q.CountAccountKeysWithAIK(ctx, pgdb.CountAccountKeysWithAIKParams{AccountID: accountID, AikPublic: aik})
}

func (p pgQueries) getSignerAIK(ctx context.Context, accountID []byte, seq int64) ([]byte, error) {
	v, err := p.q.GetSignerAIK(ctx, pgdb.GetSignerAIKParams{AccountID: accountID, Seq: seq})
	return v, pgNotFound(err)
}

func (p pgQueries) insertChainLink(ctx context.Context, accountID []byte, seq int64, hash, payload, signature []byte, receivedMs int64) error {
	return p.q.InsertChainLink(ctx, pgdb.InsertChainLinkParams{
		AccountID: accountID, Seq: seq, LinkHash: hash, SignedPayload: payload, Signature: signature, ReceivedMs: receivedMs,
	})
}

func (p pgQueries) getLinkHash(ctx context.Context, accountID []byte, seq int64) ([]byte, error) {
	v, err := p.q.GetLinkHash(ctx, pgdb.GetLinkHashParams{AccountID: accountID, Seq: seq})
	return v, pgNotFound(err)
}

func (p pgQueries) listChainLinks(ctx context.Context, accountID []byte, fromSeq, toSeq int64, maxRows int32) ([]linkRow, error) {
	rows, err := p.q.ListChainLinks(ctx, pgdb.ListChainLinksParams{AccountID: accountID, FromSeq: fromSeq, ToSeq: toSeq, MaxRows: maxRows})
	if err != nil {
		return nil, err
	}
	out := make([]linkRow, len(rows))
	for i, r := range rows {
		out[i] = linkRow{Seq: r.Seq, Payload: r.SignedPayload, Signature: r.Signature}
	}
	return out, nil
}

func (p pgQueries) insertDevice(ctx context.Context, deviceID, accountID, dsk, dxk []byte, addedSeq, addedMs int64) error {
	return p.q.InsertDevice(ctx, pgdb.InsertDeviceParams{
		DeviceID: deviceID, AccountID: accountID, DskPublic: dsk, DxkPublic: dxk, AddedSeq: addedSeq, AddedMs: addedMs,
	})
}

func (p pgQueries) getDevice(ctx context.Context, deviceID []byte) (deviceRow, error) {
	r, err := p.q.GetDevice(ctx, deviceID)
	if err != nil {
		return deviceRow{}, pgNotFound(err)
	}
	return deviceRow{r.DeviceID, r.AccountID, r.DskPublic, r.DxkPublic, r.AddedSeq, r.RemovedSeq.Valid}, nil
}

func (p pgQueries) countDevicesWithDSK(ctx context.Context, dsk []byte) (int64, error) {
	return p.q.CountDevicesWithDSK(ctx, dsk)
}

func (p pgQueries) countDevicesWithDXK(ctx context.Context, dxk []byte) (int64, error) {
	return p.q.CountDevicesWithDXK(ctx, dxk)
}

func (p pgQueries) getRegistrationCode(ctx context.Context, hash []byte, nowMs int64) ([]byte, error) {
	v, err := p.q.GetRegistrationCode(ctx, pgdb.GetRegistrationCodeParams{CodeHash: hash, NowMs: nowMs})
	return v, pgNotFound(err)
}

func (p pgQueries) listActiveDevices(ctx context.Context, accountID []byte) ([][]byte, error) {
	return p.q.ListActiveDevices(ctx, accountID)
}

func (p pgQueries) listActiveDeviceSightings(ctx context.Context, accountID []byte) ([]sightingRow, error) {
	rows, err := p.q.ListActiveDeviceSightings(ctx, accountID)
	if err != nil {
		return nil, err
	}
	out := make([]sightingRow, len(rows))
	for i, r := range rows {
		out[i] = sightingRow{r.DeviceID, r.LastSeenMs.Int64}
	}
	return out, nil
}

func (p pgQueries) markDeviceRemoved(ctx context.Context, deviceID, accountID []byte, removedSeq, removedMs int64) (int64, error) {
	return p.q.MarkDeviceRemoved(ctx, pgdb.MarkDeviceRemovedParams{
		RemovedSeq: pgInt8(removedSeq), RemovedMs: pgInt8(removedMs), DeviceID: deviceID, AccountID: accountID,
	})
}

func (p pgQueries) touchDevice(ctx context.Context, deviceID []byte, ms int64) error {
	return p.q.TouchDevice(ctx, pgdb.TouchDeviceParams{LastSeenMs: pgInt8(ms), DeviceID: deviceID})
}

func (p pgQueries) insertUsedChallenge(ctx context.Context, nonceHash []byte, expiresMs int64) (int64, error) {
	return p.q.InsertUsedChallenge(ctx, pgdb.InsertUsedChallengeParams{NonceHash: nonceHash, ExpiresMs: expiresMs})
}

func (p pgQueries) insertSession(ctx context.Context, tokenHash, accountID, deviceID []byte, createdMs, expiresMs int64) error {
	return p.q.InsertSession(ctx, pgdb.InsertSessionParams{
		TokenHash: tokenHash, AccountID: accountID, DeviceID: deviceID, CreatedMs: createdMs, ExpiresMs: expiresMs,
	})
}

func (p pgQueries) getSession(ctx context.Context, tokenHash []byte) (sessionRow, error) {
	r, err := p.q.GetSession(ctx, tokenHash)
	if err != nil {
		return sessionRow{}, pgNotFound(err)
	}
	return sessionRow{r.TokenHash, r.AccountID, r.DeviceID, r.ExpiresMs, r.RemovedSeq.Valid}, nil
}

func (p pgQueries) deleteSession(ctx context.Context, tokenHash []byte) error {
	return p.q.DeleteSession(ctx, tokenHash)
}

func (p pgQueries) deleteDeviceSessions(ctx context.Context, deviceID []byte) error {
	return p.q.DeleteDeviceSessions(ctx, deviceID)
}

func (p pgQueries) deleteExpiredSessions(ctx context.Context, nowMs int64) (int64, error) {
	return p.q.DeleteExpiredSessions(ctx, nowMs)
}

func (p pgQueries) deleteExpiredChallenges(ctx context.Context, nowMs int64) (int64, error) {
	return p.q.DeleteExpiredChallenges(ctx, nowMs)
}

func (p pgQueries) insertRegistrationCode(ctx context.Context, hash []byte, createdMs, expiresMs int64) error {
	return p.q.InsertRegistrationCode(ctx, pgdb.InsertRegistrationCodeParams{CodeHash: hash, CreatedMs: createdMs, ExpiresMs: expiresMs})
}

func (p pgQueries) useRegistrationCode(ctx context.Context, hash []byte, nowMs int64) (int64, error) {
	return p.q.UseRegistrationCode(ctx, pgdb.UseRegistrationCodeParams{NowMs: pgInt8(nowMs), CodeHash: hash})
}
