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
	out := make([]AdminAccount, len(rows))
	for i, r := range rows {
		if out[i], err = sqliteAdminAccount(r); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s sqliteQueries) adminFindAccounts(ctx context.Context, name string, from, to []byte, maxRows, skip int32) ([]AdminAccount, error) {
	rows, err := s.q.AdminFindAccounts(ctx, sqlitedb.AdminFindAccountsParams{NameStart: name, IDFrom: from, IDTo: to, MaxRows: int64(maxRows), Skip: int64(skip)})
	if err != nil {
		return nil, err
	}
	out := make([]AdminAccount, len(rows))
	for i, r := range rows {
		if out[i], err = sqliteAdminAccount(sqlitedb.AdminListAccountsRow(r)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func sqliteAdminAccount(r sqlitedb.AdminListAccountsRow) (AdminAccount, error) {
	id, err := ids.FromBytes(r.ID)
	return AdminAccount{ID: id, CreatedMs: r.CreatedMs, Plan: r.Plan.String, SyncBytes: r.SyncBytes, BlobBytes: r.BlobBytes,
		Epoch: r.Epoch, ChainSeq: r.ChainSeq, ActiveDevices: r.ActiveDevices, AllDevices: r.AllDevices, LastSeenMs: r.LastSeenMs,
		Username: r.Username, Friends: r.Friends}, err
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
		out = append(out, AdminDevice{ID: id, AddedMs: r.AddedMs, RemovedMs: r.RemovedMs.Int64, LastSeenMs: r.LastSeenMs.Int64, Mail: r.Mail})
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
	return toSightings(len(rows), func(i int) ([]byte, int64, string) {
		return rows[i].AccountID, rows[i].LastSeenMs.Int64, rows[i].Username
	})
}

func (s sqliteQueries) adminDevicesByDay(ctx context.Context, sinceMs int64) ([]AdminDay, error) {
	rows, err := s.q.AdminDevicesByDay(ctx, sinceMs)
	out := make([]AdminDay, len(rows))
	for i, r := range rows {
		out[i] = AdminDay(r)
	}
	return out, err
}

// Both sides of a friendship are written with one time, so a day's rows are
// always even.
func (s sqliteQueries) adminFriendshipsByDay(ctx context.Context, sinceMs int64) ([]AdminDay, error) {
	rows, err := s.q.AdminFriendshipsByDay(ctx, sinceMs)
	out := make([]AdminDay, len(rows))
	for i, r := range rows {
		out[i] = AdminDay{Day: r.Day, N: r.N / 2}
	}
	return out, err
}

func (s sqliteQueries) adminFriends(ctx context.Context, nowMs int64) (AdminFriends, error) {
	r, err := s.q.AdminFriends(ctx, nowMs)
	if err != nil {
		return AdminFriends{}, err
	}
	return AdminFriends{Usernames: r.Usernames, Friendships: r.FriendshipRows / 2, WithFriends: r.WithFriends, Requests: r.Requests,
		Invites: r.Invites, Blocks: r.Blocks, SharedPlaylists: r.SharedPlaylists, PlaylistAccounts: r.PlaylistAccounts,
		FriendDevices: r.FriendDevices, Mail: r.Mail, MailBytes: r.MailBytes, MailDevices: r.MailDevices, OldestMailMs: r.OldestMailMs}, nil
}

func (s sqliteQueries) adminRooms(ctx context.Context, maxRows int32) ([]AdminRoom, error) {
	rows, err := s.q.AdminRooms(ctx, int64(maxRows))
	out := make([]AdminRoom, len(rows))
	for i, r := range rows {
		out[i] = AdminRoom{CreatedMs: r.CreatedMs, Plan: r.Plan.String, Members: r.Members}
	}
	return out, err
}
