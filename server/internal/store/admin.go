// The operator's console (`koda-cloud admin`, docs/server.md section 7): what
// an operator may see and change. Only counts, sizes, times, plans and
// usernames; no method here returns a ciphertext, a key or a label, or says who
// is friends or in a room with whom.

package store

import (
	"context"
	"errors"
	"time"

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
	// MaxAdminRooms is the most open rooms listed.
	MaxAdminRooms = 200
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
	LastSeenMs    int64  // 0 when no device has been seen
	Username      string // "" when it has none
	Friends       int64
}

// AdminDevice is one device of an account: when it joined, left and was last
// seen. Its name is sealed (chain.md, "Labels") and never leaves the client.
type AdminDevice struct {
	ID         ids.ID
	AddedMs    int64
	RemovedMs  int64 // 0 while active
	LastSeenMs int64 // 0 when never seen
	Mail       int64 // letters and group messages it has not fetched
}

// AdminUsage is what one account keeps on the server. Rooms and
// SharedPlaylists are the ones it owns.
type AdminUsage struct {
	Ops             int64
	Snapshots       int64
	Username        string
	Friends         int64
	Requests        int64 // waiting for this account's answer
	Rooms           int64
	SharedPlaylists int64
}

// AdminFriends is what friends keep on the server, counted.
type AdminFriends struct {
	Usernames        int64
	Friendships      int64
	WithFriends      int64 // accounts with at least one friend
	Requests         int64 // waiting for an answer
	Invites          int64 // invitation links that still work
	Blocks           int64
	SharedPlaylists  int64
	PlaylistAccounts int64 // accounts in at least one shared playlist
	FriendDevices    int64 // active devices whose app has friends
	Mail             int64
	MailBytes        int64
	MailDevices      int64
	OldestMailMs     int64 // 0 when nothing waits
}

// AdminRoom is one open room: how many are in it, never who.
type AdminRoom struct {
	CreatedMs int64
	Plan      string // the host's; "" is the default plan
	Members   int64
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
	Friends  []AdminDay // friendships made
}

type adminQueries interface {
	adminCounts(ctx context.Context, nowMs, dayAgo, weekAgo, monthAgo int64) (AdminCounts, error)
	adminDatabaseBytes(ctx context.Context) (int64, error)
	adminListAccounts(ctx context.Context, maxRows, skip int32) ([]AdminAccount, error)
	adminFindAccounts(ctx context.Context, name string, from, to []byte, maxRows, skip int32) ([]AdminAccount, error)
	adminAccountDevices(ctx context.Context, accountID []byte, maxRows int32) ([]AdminDevice, error)
	adminAccountUsage(ctx context.Context, accountID []byte) (AdminUsage, error)
	adminSetPlan(ctx context.Context, accountID []byte, plan string) (int64, error)
	adminListRegistrationCodes(ctx context.Context, maxRows int32) ([]AdminCode, error)
	adminDeleteRegistrationCode(ctx context.Context, hash []byte) (int64, error)
	adminOpsByDay(ctx context.Context, sinceMs int64) ([]AdminDay, error)
	adminAccountsByDay(ctx context.Context, sinceMs int64) ([]AdminDay, error)
	adminDevicesByDay(ctx context.Context, sinceMs int64) ([]AdminDay, error)
	adminFriendshipsByDay(ctx context.Context, sinceMs int64) ([]AdminDay, error)
	adminFriends(ctx context.Context, nowMs int64) (AdminFriends, error)
	adminRooms(ctx context.Context, maxRows int32) ([]AdminRoom, error)
	adminDeviceSightings(ctx context.Context, maxRows int32) ([]AdminSighting, error)
}

// AdminSighting is one active device's last sighting.
type AdminSighting struct {
	AccountID  ids.ID
	Username   string // the account's, "" when it has none
	LastSeenMs int64  // 0 when never seen
}

// MaxAdminSightings bounds the overview's field of devices.
const MaxAdminSightings = 2000

// AdminDeviceSightings lists active devices' last sightings, grouped by
// account, at most MaxAdminSightings.
func (d *DB) AdminDeviceSightings(ctx context.Context) ([]AdminSighting, error) {
	return d.b.q().adminDeviceSightings(ctx, MaxAdminSightings)
}

func toSightings(n int, get func(i int) ([]byte, int64, string)) ([]AdminSighting, error) {
	out := make([]AdminSighting, n)
	for i := range out {
		raw, seen, name := get(i)
		id, err := ids.FromBytes(raw)
		if err != nil {
			return nil, err
		}
		out[i] = AdminSighting{AccountID: id, Username: name, LastSeenMs: seen}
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

// AdminFindAccounts lists the accounts whose username or id starts with start,
// newest first, from the skip-th.
func (d *DB) AdminFindAccounts(ctx context.Context, start string, limit, skip int) ([]AdminAccount, error) {
	if start == "" || len(start) > ids.TextSize || limit < 1 || limit > MaxAdminAccounts || skip < 0 || skip > 1<<30 {
		return nil, ErrConflict
	}
	from, to, ok := ids.PrefixRange(start)
	if !ok {
		// No id starts so: a range that holds nothing.
		from, to = ids.ID{1}, ids.ID{}
	}
	return d.b.q().adminFindAccounts(ctx, start, from[:], to[:], int32(limit), int32(skip))
}

// AdminFriends counts what friends keep on the server.
func (d *DB) AdminFriends(ctx context.Context, nowMs int64) (AdminFriends, error) {
	return d.b.q().adminFriends(ctx, nowMs)
}

// AdminRooms lists the rooms open now, oldest first, at most MaxAdminRooms.
func (d *DB) AdminRooms(ctx context.Context) ([]AdminRoom, error) {
	return d.b.q().adminRooms(ctx, MaxAdminRooms)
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
	return d.changeTx(ctx, ids.ID{}, time.Now().UnixMilli(), func(t *txn) error {
		if _, err := t.lockAccounts(ctx, []ids.ID{id}); err != nil {
			return err
		}
		return t.deleteAccount(ctx, id)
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
// accounts created, the devices added and the friendships made.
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
	if a.Devices, err = q.adminDevicesByDay(ctx, sinceMs); err != nil {
		return a, err
	}
	a.Friends, err = q.adminFriendshipsByDay(ctx, sinceMs)
	return a, err
}
