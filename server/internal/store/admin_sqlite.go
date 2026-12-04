// Operator console queries for SQLite; see admin.go.

package store

import (
	"context"
	"database/sql"

	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store/sqlite/sqlitedb"
)

func (s sqliteQueries) adminCounts(ctx context.Context, nowMs, dayAgo, weekAgo, monthAgo int64) (AdminCounts, error) {
	r, err := s.q.AdminCounts(ctx, sqlitedb.AdminCountsParams{NowMs: nowMs, DayAgo: nullInt(dayAgo), WeekAgo: nullInt(weekAgo), MonthAgo: nullInt(monthAgo)})
	if err != nil {
		return AdminCounts{}, err
	}
	return AdminCounts(r), nil
}

// adminDatabaseBytes is not measured on SQLite: the file's size is on the
// operator's own disk.
func (s sqliteQueries) adminDatabaseBytes(context.Context) (int64, error) {
	return 0, ErrNoDatabaseSize
}

func (s sqliteQueries) adminListAccounts(ctx context.Context, maxRows, skip int32) ([]AdminAccount, error) {
	rows, err := s.q.AdminListAccounts(ctx, sqlitedb.AdminListAccountsParams{MaxRows: int64(maxRows), Skip: int64(skip)})
	if err != nil {
		return nil, err
	}
	out := make([]AdminAccount, 0, len(rows))
	for _, r := range rows {
		id, err := ids.FromBytes(r.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, AdminAccount{ID: id, CreatedMs: r.CreatedMs, Plan: r.Plan.String, SyncBytes: r.SyncBytes, BlobBytes: r.BlobBytes,
			Epoch: r.Epoch, ChainSeq: r.ChainSeq, ActiveDevices: r.ActiveDevices, AllDevices: r.AllDevices, LastSeenMs: r.LastSeenMs})
	}
	return out, nil
}

func (s sqliteQueries) adminAccountDevices(ctx context.Context, accountID []byte, maxRows int32) ([]AdminDevice, error) {
	rows, err := s.q.AdminAccountDevices(ctx, sqlitedb.AdminAccountDevicesParams{AccountID: accountID, MaxRows: int64(maxRows)})
	if err != nil {
		return nil, err
	}
	out := make([]AdminDevice, 0, len(rows))
	for _, r := range rows {
		id, err := ids.FromBytes(r.DeviceID)
		if err != nil {
			return nil, err
		}
		out = append(out, AdminDevice{ID: id, AddedMs: r.AddedMs, RemovedMs: r.RemovedMs.Int64, LastSeenMs: r.LastSeenMs.Int64})
	}
	return out, nil
}

func (s sqliteQueries) adminAccountUsage(ctx context.Context, accountID []byte) (AdminUsage, error) {
	r, err := s.q.AdminAccountUsage(ctx, accountID)
	return AdminUsage(r), err
}

func (s sqliteQueries) adminSetPlan(ctx context.Context, accountID []byte, plan string) (int64, error) {
	return s.q.AdminSetPlan(ctx, sqlitedb.AdminSetPlanParams{Plan: sql.NullString{String: plan, Valid: plan != ""}, ID: accountID})
}

func (s sqliteQueries) adminListRegistrationCodes(ctx context.Context, maxRows int32) ([]AdminCode, error) {
	rows, err := s.q.AdminListRegistrationCodes(ctx, int64(maxRows))
	if err != nil {
		return nil, err
	}
	out := make([]AdminCode, len(rows))
	for i, r := range rows {
		out[i] = AdminCode{Hash: r.CodeHash, CreatedMs: r.CreatedMs, ExpiresMs: r.ExpiresMs, UsedMs: r.UsedMs.Int64}
	}
	return out, nil
}

func (s sqliteQueries) adminDeleteRegistrationCode(ctx context.Context, hash []byte) (int64, error) {
	return s.q.AdminDeleteRegistrationCode(ctx, hash)
}

func (s sqliteQueries) adminOpsByDay(ctx context.Context, sinceMs int64) ([]AdminDay, error) {
	rows, err := s.q.AdminOpsByDay(ctx, sinceMs)
	out := make([]AdminDay, len(rows))
	for i, r := range rows {
		out[i] = AdminDay(r)
	}
	return out, err
}

func (s sqliteQueries) adminAccountsByDay(ctx context.Context, sinceMs int64) ([]AdminDay, error) {
	rows, err := s.q.AdminAccountsByDay(ctx, sinceMs)
	out := make([]AdminDay, len(rows))
	for i, r := range rows {
		out[i] = AdminDay(r)
	}
	return out, err
}

func (s sqliteQueries) adminDeviceSightings(ctx context.Context, maxRows int32) ([]AdminSighting, error) {
	rows, err := s.q.AdminDeviceSightings(ctx, int64(maxRows))
	if err != nil {
		return nil, err
	}
	return toSightings(len(rows), func(i int) ([]byte, int64) { return rows[i].AccountID, rows[i].LastSeenMs.Int64 })
}

func (s sqliteQueries) adminDevicesByDay(ctx context.Context, sinceMs int64) ([]AdminDay, error) {
	rows, err := s.q.AdminDevicesByDay(ctx, sinceMs)
	out := make([]AdminDay, len(rows))
	for i, r := range rows {
		out[i] = AdminDay(r)
	}
	return out, err
}
