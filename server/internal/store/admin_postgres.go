// Operator console queries for PostgreSQL; see admin.go.

package store

import (
	"context"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store/postgres/pgdb"
)

func (p pgQueries) adminCounts(ctx context.Context, nowMs, dayAgo, weekAgo, monthAgo int64) (AdminCounts, error) {
	r, err := p.q.AdminCounts(ctx, pgdb.AdminCountsParams{NowMs: nowMs, DayAgo: pgInt8(dayAgo), WeekAgo: pgInt8(weekAgo), MonthAgo: pgInt8(monthAgo)})
	if err != nil {
		return AdminCounts{}, err
	}
	return AdminCounts(r), nil
}

func (p pgQueries) adminDatabaseBytes(ctx context.Context) (int64, error) {
	return p.q.AdminDatabaseBytes(ctx)
}

func (p pgQueries) adminListAccounts(ctx context.Context, maxRows, skip int32) ([]AdminAccount, error) {
	rows, err := p.q.AdminListAccounts(ctx, pgdb.AdminListAccountsParams{MaxRows: maxRows, Skip: skip})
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

func (p pgQueries) adminAccountDevices(ctx context.Context, accountID []byte, maxRows int32) ([]AdminDevice, error) {
	rows, err := p.q.AdminAccountDevices(ctx, pgdb.AdminAccountDevicesParams{AccountID: accountID, MaxRows: maxRows})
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

func (p pgQueries) adminAccountUsage(ctx context.Context, accountID []byte) (AdminUsage, error) {
	r, err := p.q.AdminAccountUsage(ctx, accountID)
	return AdminUsage(r), err
}

func (p pgQueries) adminSetPlan(ctx context.Context, accountID []byte, plan string) (int64, error) {
	return p.q.AdminSetPlan(ctx, pgdb.AdminSetPlanParams{Plan: pgtype.Text{String: plan, Valid: plan != ""}, ID: accountID})
}

func (p pgQueries) adminListRegistrationCodes(ctx context.Context, maxRows int32) ([]AdminCode, error) {
	rows, err := p.q.AdminListRegistrationCodes(ctx, maxRows)
	if err != nil {
		return nil, err
	}
	out := make([]AdminCode, len(rows))
	for i, r := range rows {
		out[i] = AdminCode{Hash: r.CodeHash, CreatedMs: r.CreatedMs, ExpiresMs: r.ExpiresMs, UsedMs: r.UsedMs.Int64}
	}
	return out, nil
}

func (p pgQueries) adminDeleteRegistrationCode(ctx context.Context, hash []byte) (int64, error) {
	return p.q.AdminDeleteRegistrationCode(ctx, hash)
}

func (p pgQueries) adminOpsByDay(ctx context.Context, sinceMs int64) ([]AdminDay, error) {
	rows, err := p.q.AdminOpsByDay(ctx, sinceMs)
	out := make([]AdminDay, len(rows))
	for i, r := range rows {
		out[i] = AdminDay(r)
	}
	return out, err
}

func (p pgQueries) adminAccountsByDay(ctx context.Context, sinceMs int64) ([]AdminDay, error) {
	rows, err := p.q.AdminAccountsByDay(ctx, sinceMs)
	out := make([]AdminDay, len(rows))
	for i, r := range rows {
		out[i] = AdminDay(r)
	}
	return out, err
}

func (p pgQueries) adminDeviceSightings(ctx context.Context, maxRows int32) ([]AdminSighting, error) {
	rows, err := p.q.AdminDeviceSightings(ctx, maxRows)
	if err != nil {
		return nil, err
	}
	return toSightings(len(rows), func(i int) ([]byte, int64) { return rows[i].AccountID, rows[i].LastSeenMs.Int64 })
}

func (p pgQueries) adminDevicesByDay(ctx context.Context, sinceMs int64) ([]AdminDay, error) {
	rows, err := p.q.AdminDevicesByDay(ctx, sinceMs)
	out := make([]AdminDay, len(rows))
	for i, r := range rows {
		out[i] = AdminDay(r)
	}
	return out, err
}
