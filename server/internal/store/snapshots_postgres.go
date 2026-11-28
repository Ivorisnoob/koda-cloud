// Snapshot and compaction queries for PostgreSQL; see snapshots.go.

package store

import (
	"context"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Ivorisnoob/koda-cloud/server/internal/store/postgres/pgdb"
)

func (s pgQueries) insertSnapshot(ctx context.Context, id, accountID, deviceID []byte, collection string, epoch, size, parts, createdMs, expiresMs int64) error {
	return s.q.InsertSnapshot(ctx, pgdb.InsertSnapshotParams{
		ID: id, AccountID: accountID, DeviceID: deviceID, Collection: collection, Epoch: epoch,
		Size: size, Parts: parts, CreatedMs: createdMs, ExpiresMs: expiresMs,
	})
}

func (s pgQueries) insertSnapshotHead(ctx context.Context, snapshotID, feedDeviceID []byte, seq int64) error {
	return s.q.InsertSnapshotHead(ctx, pgdb.InsertSnapshotHeadParams{SnapshotID: snapshotID, FeedDeviceID: feedDeviceID, Seq: seq})
}

func (s pgQueries) getSnapshot(ctx context.Context, id, accountID []byte) (snapshotRow, error) {
	r, err := s.q.GetSnapshot(ctx, pgdb.GetSnapshotParams{ID: id, AccountID: accountID})
	if err != nil {
		return snapshotRow{}, pgNotFound(err)
	}
	return snapshotRow{r.ID, r.DeviceID, r.Collection, r.Epoch, r.Size, r.Parts, r.PartsDone, r.BytesDone,
		r.CreatedMs, r.ExpiresMs, r.CompletedMs.Int64, r.CompletedMs.Valid}, nil
}

func (s pgQueries) listSnapshots(ctx context.Context, accountID []byte) ([]snapshotRow, error) {
	rows, err := s.q.ListSnapshots(ctx, accountID)
	if err != nil {
		return nil, err
	}
	out := make([]snapshotRow, len(rows))
	for i, r := range rows {
		out[i] = snapshotRow{r.ID, r.DeviceID, r.Collection, r.Epoch, r.Size, r.Parts, r.PartsDone, r.BytesDone,
			r.CreatedMs, r.ExpiresMs, r.CompletedMs.Int64, r.CompletedMs.Valid}
	}
	return out, nil
}

func (s pgQueries) listSnapshotHeads(ctx context.Context, snapshotID []byte) ([]headRow, error) {
	rows, err := s.q.ListSnapshotHeads(ctx, snapshotID)
	if err != nil {
		return nil, err
	}
	out := make([]headRow, len(rows))
	for i, r := range rows {
		out[i] = headRow(r)
	}
	return out, nil
}

func (s pgQueries) insertSnapshotPart(ctx context.Context, snapshotID []byte, n int64, data []byte) error {
	return s.q.InsertSnapshotPart(ctx, pgdb.InsertSnapshotPartParams{SnapshotID: snapshotID, N: n, Data: data})
}

func (s pgQueries) getSnapshotPart(ctx context.Context, snapshotID []byte, n int64) ([]byte, error) {
	v, err := s.q.GetSnapshotPart(ctx, pgdb.GetSnapshotPartParams{SnapshotID: snapshotID, N: n})
	return v, pgNotFound(err)
}

func (s pgQueries) advanceSnapshot(ctx context.Context, id []byte, oldPartsDone, size int64, completedMs *int64) (int64, error) {
	var done pgtype.Int8
	if completedMs != nil {
		done = pgInt8(*completedMs)
	}
	return s.q.AdvanceSnapshot(ctx, pgdb.AdvanceSnapshotParams{Size: size, CompletedMs: done, ID: id, OldPartsDone: oldPartsDone})
}

func (s pgQueries) deleteSnapshot(ctx context.Context, id []byte) (int64, error) {
	return s.q.DeleteSnapshot(ctx, id)
}

func (s pgQueries) listFeeds(ctx context.Context, accountID []byte) ([]feedRow, error) {
	rows, err := s.q.ListFeeds(ctx, accountID)
	if err != nil {
		return nil, err
	}
	out := make([]feedRow, len(rows))
	for i, r := range rows {
		out[i] = feedRow(r)
	}
	return out, nil
}

func (s pgQueries) listAccountAcks(ctx context.Context, accountID []byte) ([]accountAckRow, error) {
	rows, err := s.q.ListAccountAcks(ctx, accountID)
	if err != nil {
		return nil, err
	}
	out := make([]accountAckRow, len(rows))
	for i, r := range rows {
		out[i] = accountAckRow(r)
	}
	return out, nil
}

func (s pgQueries) sumOpBytesUpTo(ctx context.Context, accountID, deviceID []byte, collection string, maxSeq int64) (int64, error) {
	return s.q.SumOpBytesUpTo(ctx, pgdb.SumOpBytesUpToParams{AccountID: accountID, DeviceID: deviceID, Collection: collection, MaxSeq: maxSeq})
}

func (s pgQueries) deleteOpsUpTo(ctx context.Context, accountID, deviceID []byte, collection string, maxSeq int64) (int64, error) {
	return s.q.DeleteOpsUpTo(ctx, pgdb.DeleteOpsUpToParams{AccountID: accountID, DeviceID: deviceID, Collection: collection, MaxSeq: maxSeq})
}

func (s pgQueries) listAccountIDs(ctx context.Context, after []byte, maxRows int32) ([][]byte, error) {
	return s.q.ListAccountIDs(ctx, pgdb.ListAccountIDsParams{After: after, MaxRows: maxRows})
}
