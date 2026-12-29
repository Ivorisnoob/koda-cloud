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

func (s pgQueries) insertOps(ctx context.Context, accountID, deviceID []byte, firstPos int64, ops []NewOp, receivedMs int64) error {
	a := pgdb.InsertOpsParams{AccountID: accountID, DeviceID: deviceID, ReceivedMs: receivedMs}
	for i, op := range ops {
		a.Positions = append(a.Positions, firstPos+int64(i))
		a.Collections = append(a.Collections, op.Collection)
		a.Seqs = append(a.Seqs, int64(op.Seq))
		a.Epochs = append(a.Epochs, int64(op.Epoch))
		a.Ciphertexts = append(a.Ciphertexts, op.Ciphertext)
	}
	return s.q.InsertOps(ctx, a)
}

func (s pgQueries) sameOps(ctx context.Context, accountID, deviceID []byte, ops []opRef) ([]int64, error) {
	a := pgdb.SameOpsParams{AccountID: accountID, DeviceID: deviceID}
	for _, r := range ops {
		a.Numbers = append(a.Numbers, r.N)
		a.Collections = append(a.Collections, r.Op.Collection)
		a.Seqs = append(a.Seqs, int64(r.Op.Seq))
		a.Epochs = append(a.Epochs, int64(r.Op.Epoch))
		a.Ciphertexts = append(a.Ciphertexts, r.Op.Ciphertext)
	}
	return s.q.SameOps(ctx, a)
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
