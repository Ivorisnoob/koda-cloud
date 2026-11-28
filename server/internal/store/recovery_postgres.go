// Recovery and deletion queries for PostgreSQL; see recovery.go.

package store

import (
	"context"

	"github.com/Ivorisnoob/koda-cloud/server/internal/store/postgres/pgdb"
)

func (s pgQueries) getAccountIDByRecoveryPublic(ctx context.Context, recoveryPublic []byte) ([]byte, error) {
	v, err := s.q.GetAccountIDByRecoveryPublic(ctx, recoveryPublic)
	return v, pgNotFound(err)
}

func (s pgQueries) getRecoveryPublic(ctx context.Context, accountID []byte) ([]byte, error) {
	v, err := s.q.GetRecoveryPublic(ctx, accountID)
	return v, pgNotFound(err)
}

func (s pgQueries) replaceRecovery(ctx context.Context, accountID, oldPublic, newPublic, bundle []byte) (int64, error) {
	return s.q.ReplaceRecovery(ctx, pgdb.ReplaceRecoveryParams{NewPublic: newPublic, RecoveryBundle: bundle, ID: accountID, OldPublic: oldPublic})
}

func (s pgQueries) insertRecoveryGrant(ctx context.Context, tokenHash, accountID []byte, createdMs, expiresMs int64) error {
	return s.q.InsertRecoveryGrant(ctx, pgdb.InsertRecoveryGrantParams{TokenHash: tokenHash, AccountID: accountID, CreatedMs: createdMs, ExpiresMs: expiresMs})
}

func (s pgQueries) getRecoveryGrant(ctx context.Context, tokenHash []byte) (recoveryGrantRow, error) {
	r, err := s.q.GetRecoveryGrant(ctx, tokenHash)
	if err != nil {
		return recoveryGrantRow{}, pgNotFound(err)
	}
	return recoveryGrantRow(r), nil
}

func (s pgQueries) deleteRecoveryGrant(ctx context.Context, tokenHash []byte) (int64, error) {
	return s.q.DeleteRecoveryGrant(ctx, tokenHash)
}

func (s pgQueries) deleteExpiredRecoveryGrants(ctx context.Context, nowMs int64) (int64, error) {
	return s.q.DeleteExpiredRecoveryGrants(ctx, nowMs)
}

func (s pgQueries) deleteAccount(ctx context.Context, accountID []byte) (int64, error) {
	return s.q.DeleteAccount(ctx, accountID)
}
