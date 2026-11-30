// Key update queries for PostgreSQL; see keyupdates.go.

package store

import (
	"context"

	"github.com/Ivorisnoob/koda-cloud/server/internal/store/postgres/pgdb"
)

func (s pgQueries) insertKeyUpdate(ctx context.Context, accountID []byte, seq int64, deviceID, sealed []byte) error {
	return s.q.InsertKeyUpdate(ctx, pgdb.InsertKeyUpdateParams{AccountID: accountID, Seq: seq, DeviceID: deviceID, Sealed: sealed})
}

func (s pgQueries) listKeyUpdates(ctx context.Context, accountID, deviceID []byte, afterSeq int64, maxRows int32) ([]keyUpdateRow, error) {
	rows, err := s.q.ListKeyUpdates(ctx, pgdb.ListKeyUpdatesParams{AccountID: accountID, DeviceID: deviceID, AfterSeq: afterSeq, MaxRows: maxRows})
	if err != nil {
		return nil, err
	}
	out := make([]keyUpdateRow, len(rows))
	for i, r := range rows {
		out[i] = keyUpdateRow{Seq: r.Seq, Sealed: r.Sealed}
	}
	return out, nil
}

func (s pgQueries) deleteDeviceKeyUpdates(ctx context.Context, accountID, deviceID []byte) error {
	return s.q.DeleteDeviceKeyUpdates(ctx, pgdb.DeleteDeviceKeyUpdatesParams{AccountID: accountID, DeviceID: deviceID})
}
