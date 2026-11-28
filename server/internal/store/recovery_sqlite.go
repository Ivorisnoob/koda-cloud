// Recovery and deletion queries for SQLite; see recovery.go.

package store

import (
	"context"

	"github.com/Ivorisnoob/koda-cloud/server/internal/store/sqlite/sqlitedb"
)

func (s sqliteQueries) getAccountIDByRecoveryPublic(ctx context.Context, recoveryPublic []byte) ([]byte, error) {
	v, err := s.q.GetAccountIDByRecoveryPublic(ctx, recoveryPublic)
	return v, notFound(err)
}

func (s sqliteQueries) getRecoveryPublic(ctx context.Context, accountID []byte) ([]byte, error) {
	v, err := s.q.GetRecoveryPublic(ctx, accountID)
	return v, notFound(err)
}

func (s sqliteQueries) replaceRecovery(ctx context.Context, accountID, oldPublic, newPublic, bundle []byte) (int64, error) {
	return s.q.ReplaceRecovery(ctx, sqlitedb.ReplaceRecoveryParams{NewPublic: newPublic, RecoveryBundle: bundle, ID: accountID, OldPublic: oldPublic})
}

func (s sqliteQueries) insertRecoveryGrant(ctx context.Context, tokenHash, accountID []byte, createdMs, expiresMs int64) error {
	return s.q.InsertRecoveryGrant(ctx, sqlitedb.InsertRecoveryGrantParams{TokenHash: tokenHash, AccountID: accountID, CreatedMs: createdMs, ExpiresMs: expiresMs})
}

func (s sqliteQueries) getRecoveryGrant(ctx context.Context, tokenHash []byte) (recoveryGrantRow, error) {
	r, err := s.q.GetRecoveryGrant(ctx, tokenHash)
	if err != nil {
		return recoveryGrantRow{}, notFound(err)
	}
	return recoveryGrantRow(r), nil
}

func (s sqliteQueries) deleteRecoveryGrant(ctx context.Context, tokenHash []byte) (int64, error) {
	return s.q.DeleteRecoveryGrant(ctx, tokenHash)
}

func (s sqliteQueries) deleteExpiredRecoveryGrants(ctx context.Context, nowMs int64) (int64, error) {
	return s.q.DeleteExpiredRecoveryGrants(ctx, nowMs)
}

func (s sqliteQueries) deleteAccount(ctx context.Context, accountID []byte) (int64, error) {
	return s.q.DeleteAccount(ctx, accountID)
}
