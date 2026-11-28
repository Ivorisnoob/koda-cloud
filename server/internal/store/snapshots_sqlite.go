// Snapshot and compaction queries for SQLite; see snapshots.go.

package store

import (
	"context"
	"database/sql"

	"github.com/Ivorisnoob/koda-cloud/server/internal/store/sqlite/sqlitedb"
)

func (s sqliteQueries) insertSnapshot(ctx context.Context, id, accountID, deviceID []byte, collection string, epoch, size, parts, createdMs, expiresMs int64) error {
	return s.q.InsertSnapshot(ctx, sqlitedb.InsertSnapshotParams{
		ID: id, AccountID: accountID, DeviceID: deviceID, Collection: collection, Epoch: epoch,
		Size: size, Parts: parts, CreatedMs: createdMs, ExpiresMs: expiresMs,
	})
}

func (s sqliteQueries) insertSnapshotHead(ctx context.Context, snapshotID, feedDeviceID []byte, seq int64) error {
	return s.q.InsertSnapshotHead(ctx, sqlitedb.InsertSnapshotHeadParams{SnapshotID: snapshotID, FeedDeviceID: feedDeviceID, Seq: seq})
}

func (s sqliteQueries) getSnapshot(ctx context.Context, id, accountID []byte) (snapshotRow, error) {
	r, err := s.q.GetSnapshot(ctx, sqlitedb.GetSnapshotParams{ID: id, AccountID: accountID})
	if err != nil {
		return snapshotRow{}, notFound(err)
	}
	return snapshotRow{r.ID, r.DeviceID, r.Collection, r.Epoch, r.Size, r.Parts, r.PartsDone, r.BytesDone,
		r.CreatedMs, r.ExpiresMs, r.CompletedMs.Int64, r.CompletedMs.Valid}, nil
}

func (s sqliteQueries) listSnapshots(ctx context.Context, accountID []byte) ([]snapshotRow, error) {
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

func (s sqliteQueries) listSnapshotHeads(ctx context.Context, snapshotID []byte) ([]headRow, error) {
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

func (s sqliteQueries) insertSnapshotPart(ctx context.Context, snapshotID []byte, n int64, data []byte) error {
	return s.q.InsertSnapshotPart(ctx, sqlitedb.InsertSnapshotPartParams{SnapshotID: snapshotID, N: n, Data: data})
}

func (s sqliteQueries) getSnapshotPart(ctx context.Context, snapshotID []byte, n int64) ([]byte, error) {
	v, err := s.q.GetSnapshotPart(ctx, sqlitedb.GetSnapshotPartParams{SnapshotID: snapshotID, N: n})
	return v, notFound(err)
}

func (s sqliteQueries) advanceSnapshot(ctx context.Context, id []byte, oldPartsDone, size int64, completedMs *int64) (int64, error) {
	var done sql.NullInt64
	if completedMs != nil {
		done = nullInt(*completedMs)
	}
	return s.q.AdvanceSnapshot(ctx, sqlitedb.AdvanceSnapshotParams{Size: size, CompletedMs: done, ID: id, OldPartsDone: oldPartsDone})
}

func (s sqliteQueries) deleteSnapshot(ctx context.Context, id []byte) (int64, error) {
	return s.q.DeleteSnapshot(ctx, id)
}

func (s sqliteQueries) listFeeds(ctx context.Context, accountID []byte) ([]feedRow, error) {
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

func (s sqliteQueries) listAccountAcks(ctx context.Context, accountID []byte) ([]accountAckRow, error) {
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

func (s sqliteQueries) sumOpBytesUpTo(ctx context.Context, accountID, deviceID []byte, collection string, maxSeq int64) (int64, error) {
	return s.q.SumOpBytesUpTo(ctx, sqlitedb.SumOpBytesUpToParams{AccountID: accountID, DeviceID: deviceID, Collection: collection, MaxSeq: maxSeq})
}

func (s sqliteQueries) deleteOpsUpTo(ctx context.Context, accountID, deviceID []byte, collection string, maxSeq int64) (int64, error) {
	return s.q.DeleteOpsUpTo(ctx, sqlitedb.DeleteOpsUpToParams{AccountID: accountID, DeviceID: deviceID, Collection: collection, MaxSeq: maxSeq})
}

func (s sqliteQueries) listAccountIDs(ctx context.Context, after []byte, maxRows int32) ([][]byte, error) {
	return s.q.ListAccountIDs(ctx, sqlitedb.ListAccountIDsParams{After: after, MaxRows: int64(maxRows)})
}
