// Sync queries for SQLite; see sync.go.

package store

import (
	"context"

	"github.com/Ivorisnoob/koda-cloud/server/internal/store/sqlite/sqlitedb"
)

func (s sqliteQueries) getOpPos(ctx context.Context, accountID []byte) (int64, error) {
	v, err := s.q.GetOpPos(ctx, accountID)
	return v, notFound(err)
}

func (s sqliteQueries) setOpPos(ctx context.Context, accountID []byte, oldPos, newPos int64) (int64, error) {
	return s.q.SetOpPos(ctx, sqlitedb.SetOpPosParams{NewPos: newPos, ID: accountID, OldPos: oldPos})
}

func (s sqliteQueries) getFeedHead(ctx context.Context, accountID, deviceID []byte, collection string) (int64, error) {
	v, err := s.q.GetFeedHead(ctx, sqlitedb.GetFeedHeadParams{AccountID: accountID, DeviceID: deviceID, Collection: collection})
	return v, notFound(err)
}

func (s sqliteQueries) setFeedHead(ctx context.Context, accountID, deviceID []byte, collection string, head int64) error {
	return s.q.SetFeedHead(ctx, sqlitedb.SetFeedHeadParams{AccountID: accountID, DeviceID: deviceID, Collection: collection, HeadSeq: head})
}

func (s sqliteQueries) insertOp(ctx context.Context, accountID []byte, pos int64, deviceID []byte, collection string, seq, epoch int64, ciphertext []byte, receivedMs int64) error {
	return s.q.InsertOp(ctx, sqlitedb.InsertOpParams{
		AccountID: accountID, Pos: pos, DeviceID: deviceID, Collection: collection,
		Seq: seq, Epoch: epoch, Ciphertext: ciphertext, ReceivedMs: receivedMs,
	})
}

func (s sqliteQueries) getOp(ctx context.Context, accountID, deviceID []byte, collection string, seq int64) (storedOpRow, error) {
	r, err := s.q.GetOp(ctx, sqlitedb.GetOpParams{AccountID: accountID, DeviceID: deviceID, Collection: collection, Seq: seq})
	if err != nil {
		return storedOpRow{}, notFound(err)
	}
	return storedOpRow(r), nil
}

func (s sqliteQueries) listOpsAfter(ctx context.Context, accountID []byte, afterPos, toPos int64, reader []byte, maxRows int32) ([]opRow, error) {
	rows, err := s.q.ListOpsAfter(ctx, sqlitedb.ListOpsAfterParams{AccountID: accountID, AfterPos: afterPos, ToPos: toPos, Reader: reader, MaxRows: int64(maxRows)})
	if err != nil {
		return nil, err
	}
	out := make([]opRow, len(rows))
	for i, r := range rows {
		out[i] = opRow(r)
	}
	return out, nil
}

func (s sqliteQueries) upsertAck(ctx context.Context, accountID, deviceID, feedDeviceID []byte, collection string, seq, updatedMs int64) error {
	return s.q.UpsertAck(ctx, sqlitedb.UpsertAckParams{
		AccountID: accountID, DeviceID: deviceID, FeedDeviceID: feedDeviceID, Collection: collection, Seq: seq, UpdatedMs: updatedMs,
	})
}

func (s sqliteQueries) listAcks(ctx context.Context, accountID, deviceID []byte) ([]ackRow, error) {
	rows, err := s.q.ListAcks(ctx, sqlitedb.ListAcksParams{AccountID: accountID, DeviceID: deviceID})
	if err != nil {
		return nil, err
	}
	out := make([]ackRow, len(rows))
	for i, r := range rows {
		out[i] = ackRow(r)
	}
	return out, nil
}

func (s sqliteQueries) addSyncBytes(ctx context.Context, accountID []byte, delta int64) (int64, error) {
	return s.q.AddSyncBytes(ctx, sqlitedb.AddSyncBytesParams{Delta: delta, ID: accountID})
}
