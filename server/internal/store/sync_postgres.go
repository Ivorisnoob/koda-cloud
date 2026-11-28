// Sync queries for PostgreSQL; see sync.go.

package store

import (
	"context"

	"github.com/Ivorisnoob/koda-cloud/server/internal/store/postgres/pgdb"
)

func (s pgQueries) getOpPos(ctx context.Context, accountID []byte) (int64, error) {
	v, err := s.q.GetOpPos(ctx, accountID)
	return v, pgNotFound(err)
}

func (s pgQueries) setOpPos(ctx context.Context, accountID []byte, oldPos, newPos int64) (int64, error) {
	return s.q.SetOpPos(ctx, pgdb.SetOpPosParams{NewPos: newPos, ID: accountID, OldPos: oldPos})
}

func (s pgQueries) getFeedHead(ctx context.Context, accountID, deviceID []byte, collection string) (int64, error) {
	v, err := s.q.GetFeedHead(ctx, pgdb.GetFeedHeadParams{AccountID: accountID, DeviceID: deviceID, Collection: collection})
	return v, pgNotFound(err)
}

func (s pgQueries) setFeedHead(ctx context.Context, accountID, deviceID []byte, collection string, head int64) error {
	return s.q.SetFeedHead(ctx, pgdb.SetFeedHeadParams{AccountID: accountID, DeviceID: deviceID, Collection: collection, HeadSeq: head})
}

func (s pgQueries) insertOp(ctx context.Context, accountID []byte, pos int64, deviceID []byte, collection string, seq, epoch int64, ciphertext []byte, receivedMs int64) error {
	return s.q.InsertOp(ctx, pgdb.InsertOpParams{
		AccountID: accountID, Pos: pos, DeviceID: deviceID, Collection: collection,
		Seq: seq, Epoch: epoch, Ciphertext: ciphertext, ReceivedMs: receivedMs,
	})
}

func (s pgQueries) getOp(ctx context.Context, accountID, deviceID []byte, collection string, seq int64) (storedOpRow, error) {
	r, err := s.q.GetOp(ctx, pgdb.GetOpParams{AccountID: accountID, DeviceID: deviceID, Collection: collection, Seq: seq})
	if err != nil {
		return storedOpRow{}, pgNotFound(err)
	}
	return storedOpRow(r), nil
}

func (s pgQueries) listOpsAfter(ctx context.Context, accountID []byte, afterPos, toPos int64, reader []byte, maxRows int32) ([]opRow, error) {
	rows, err := s.q.ListOpsAfter(ctx, pgdb.ListOpsAfterParams{AccountID: accountID, AfterPos: afterPos, ToPos: toPos, Reader: reader, MaxRows: maxRows})
	if err != nil {
		return nil, err
	}
	out := make([]opRow, len(rows))
	for i, r := range rows {
		out[i] = opRow(r)
	}
	return out, nil
}

func (s pgQueries) upsertAck(ctx context.Context, accountID, deviceID, feedDeviceID []byte, collection string, seq, updatedMs int64) error {
	return s.q.UpsertAck(ctx, pgdb.UpsertAckParams{
		AccountID: accountID, DeviceID: deviceID, FeedDeviceID: feedDeviceID, Collection: collection, Seq: seq, UpdatedMs: updatedMs,
	})
}

func (s pgQueries) listAcks(ctx context.Context, accountID, deviceID []byte) ([]ackRow, error) {
	rows, err := s.q.ListAcks(ctx, pgdb.ListAcksParams{AccountID: accountID, DeviceID: deviceID})
	if err != nil {
		return nil, err
	}
	out := make([]ackRow, len(rows))
	for i, r := range rows {
		out[i] = ackRow(r)
	}
	return out, nil
}

func (s pgQueries) addSyncBytes(ctx context.Context, accountID []byte, delta int64) (int64, error) {
	return s.q.AddSyncBytes(ctx, pgdb.AddSyncBytesParams{Delta: delta, ID: accountID})
}
