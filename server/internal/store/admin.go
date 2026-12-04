// The operator's console (`koda-cloud admin`, docs/server.md section 7): what
// an operator may see and change. Only counts, sizes, times and plans; no
// method here returns a ciphertext, a key or a label.

package store

import (
	"context"
	"errors"

	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
)

// Admin limits. Every list is bounded before it is read.
const (
	// MaxAdminAccounts is the most accounts one page lists.
	MaxAdminAccounts = 500
	// maxAdminDevices bounds an account's device list: the active devices
	// (at most 1000) and a margin of removed ones.
	maxAdminDevices = 2000
	// MaxAdminCodes is the most registration codes listed.
	MaxAdminCodes = 500
)

// ErrNoDatabaseSize reports a dialect that cannot measure its database.
var ErrNoDatabaseSize = errors.New("store: database size not measured")

// AdminCounts is the server at a glance.
type AdminCounts struct {
	Accounts       int64
	ActiveDevices  int64
	RemovedDevices int64
	SyncBytes      int64
	BlobBytes      int64
	Ops            int64
	Snapshots      int64
	Sessions       int64
	Mailboxes      int64
	OpenCodes      int64
	SeenDay        int64
	SeenWeek       int64
	SeenMonth      int64
}

// AdminAccount is one account as the operator sees it.
type AdminAccount struct {
	ID            ids.ID
	CreatedMs     int64
	Plan          string // "" is the default plan
	SyncBytes     int64
	BlobBytes     int64
	Epoch         int64
	ChainSeq      int64
	ActiveDevices int64
	AllDevices    int64
	LastSeenMs    int64 // 0 when no device has been seen
}

// AdminDevice is one device of an account: when it joined, left and was last
// seen. Its name is sealed (chain.md, "Labels") and never leaves the client.
type AdminDevice struct {
	ID         ids.ID
	AddedMs    int64
	RemovedMs  int64 // 0 while active
	LastSeenMs int64 // 0 when never seen
}

// AdminUsage is what one account keeps on the server.
type AdminUsage struct {
	Ops       int64
	Snapshots int64
}

// AdminCode is one registration code. The code itself is never stored, only
// its hash, which names it here.
type AdminCode struct {
	Hash      []byte
	CreatedMs int64
	ExpiresMs int64
	UsedMs    int64 // 0 while unused
}

// AdminDay is a count for one UTC day, numbered from the Unix epoch.
type AdminDay struct {
	Day int64
	N   int64
}

// AdminActivity is the server's recent history, by day.
type AdminActivity struct {
	Ops      []AdminDay
	Accounts []AdminDay
	Devices  []AdminDay
}

type adminQueries interface {
	adminCounts(ctx context.Context, nowMs, dayAgo, weekAgo, monthAgo int64) (AdminCounts, error)
	adminDatabaseBytes(ctx context.Context) (int64, error)
	adminListAccounts(ctx context.Context, maxRows, skip int32) ([]AdminAccount, error)
	adminAccountDevices(ctx context.Context, accountID []byte, maxRows int32) ([]AdminDevice, error)
	adminAccountUsage(ctx context.Context, accountID []byte) (AdminUsage, error)
	adminSetPlan(ctx context.Context, accountID []byte, plan string) (int64, error)
	adminListRegistrationCodes(ctx context.Context, maxRows int32) ([]AdminCode, error)
	adminDeleteRegistrationCode(ctx context.Context, hash []byte) (int64, error)
	adminOpsByDay(ctx context.Context, sinceMs int64) ([]AdminDay, error)
	adminAccountsByDay(ctx context.Context, sinceMs int64) ([]AdminDay, error)
	adminDevicesByDay(ctx context.Context, sinceMs int64) ([]AdminDay, error)
	adminDeviceSightings(ctx context.Context, maxRows int32) ([]AdminSighting, error)
}

// AdminSighting is one active device's last sighting.
type AdminSighting struct {
	AccountID  ids.ID
	LastSeenMs int64 // 0 when never seen
}

// MaxAdminSightings bounds the overview's field of devices.
const MaxAdminSightings = 2000

// AdminDeviceSightings lists active devices' last sightings, grouped by
// account, at most MaxAdminSightings.
func (d *DB) AdminDeviceSightings(ctx context.Context) ([]AdminSighting, error) {
	return d.b.q().adminDeviceSightings(ctx, MaxAdminSightings)
}

func toSightings(n int, get func(i int) ([]byte, int64)) ([]AdminSighting, error) {
	out := make([]AdminSighting, n)
	for i := range out {
		raw, seen := get(i)
		id, err := ids.FromBytes(raw)
		if err != nil {
			return nil, err
		}
		out[i] = AdminSighting{AccountID: id, LastSeenMs: seen}
	}
	return out, nil
}

const dayMs = 24 * 60 * 60 * 1000

// AdminCounts counts accounts, devices, data and open sessions, and the
// active devices seen in the last day, week and 30 days.
func (d *DB) AdminCounts(ctx context.Context, nowMs int64) (AdminCounts, error) {
	return d.b.q().adminCounts(ctx, nowMs, nowMs-dayMs, nowMs-7*dayMs, nowMs-30*dayMs)
}

// AdminDatabaseBytes is the database's size on disk, or ErrNoDatabaseSize.
func (d *DB) AdminDatabaseBytes(ctx context.Context) (int64, error) {
	return d.b.q().adminDatabaseBytes(ctx)
}

// AdminAccounts lists accounts, newest first, from the skip-th.
func (d *DB) AdminAccounts(ctx context.Context, limit, skip int) ([]AdminAccount, error) {
	if limit < 1 || limit > MaxAdminAccounts || skip < 0 || skip > 1<<30 {
		return nil, ErrConflict
	}
	return d.b.q().adminListAccounts(ctx, int32(limit), int32(skip))
}

// AdminAccount reads one account with its devices and usage.
func (d *DB) AdminAccount(ctx context.Context, id ids.ID) (Account, []AdminDevice, AdminUsage, error) {
	q := d.b.q()
	r, err := q.getAccount(ctx, id[:], false)
	if err != nil {
		return Account{}, nil, AdminUsage{}, err
	}
	a, err := toAccount(r)
	if err != nil {
		return Account{}, nil, AdminUsage{}, err
	}
	devs, err := q.adminAccountDevices(ctx, id[:], maxAdminDevices)
	if err != nil {
		return Account{}, nil, AdminUsage{}, err
	}
	u, err := q.adminAccountUsage(ctx, id[:])
	if err != nil {
		return Account{}, nil, AdminUsage{}, err
	}
	return a, devs, u, nil
}

// AdminSetPlan puts an account on a plan; "" is the server's default plan.
// The caller checks the plan exists. Losing a plan deletes nothing: devices
// over the new limit go read-only (security.md, invariant 11).
func (d *DB) AdminSetPlan(ctx context.Context, id ids.ID, plan string) error {
	if len(plan) > 32 {
		return ErrConflict
	}
	n, err := d.b.q().adminSetPlan(ctx, id[:], plan)
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrNotFound
	}
	return nil
}

// AdminDeleteAccount deletes an account and everything it holds, as the
// operator. It is the same deletion as the account's own (DeleteAccount),
// without a device's signature: the operator holds the database anyway.
func (d *DB) AdminDeleteAccount(ctx context.Context, id ids.ID) error {
	return d.b.writeTx(ctx, func(q queries) error {
		if _, err := q.getAccount(ctx, id[:], true); err != nil {
			return err
		}
		n, err := q.deleteAccount(ctx, id[:])
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrConflict
		}
		return nil
	})
}

// AdminRegistrationCodes lists registration codes, newest first.
func (d *DB) AdminRegistrationCodes(ctx context.Context) ([]AdminCode, error) {
	return d.b.q().adminListRegistrationCodes(ctx, MaxAdminCodes)
}

// AdminDeleteRegistrationCode withdraws a code, used or not.
func (d *DB) AdminDeleteRegistrationCode(ctx context.Context, hash []byte) error {
	if len(hash) != 32 {
		return ErrNotFound
	}
	n, err := d.b.q().adminDeleteRegistrationCode(ctx, hash)
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrNotFound
	}
	return nil
}

// AdminActivity counts, per UTC day since sinceMs, the ops stored, the
// accounts created and the devices added.
func (d *DB) AdminActivity(ctx context.Context, sinceMs int64) (AdminActivity, error) {
	q := d.b.q()
	var a AdminActivity
	var err error
	if a.Ops, err = q.adminOpsByDay(ctx, sinceMs); err != nil {
		return a, err
	}
	if a.Accounts, err = q.adminAccountsByDay(ctx, sinceMs); err != nil {
		return a, err
	}
	a.Devices, err = q.adminDevicesByDay(ctx, sinceMs)
	return a, err
}
