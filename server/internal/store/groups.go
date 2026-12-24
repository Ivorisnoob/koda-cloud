// MLS key packages and groups (spec/v1/friends.md, "Groups"). The server is
// the delivery service of RFC 9750: it orders commits, one for each epoch,
// and routes bytes it cannot read. Which devices are in a group here decides
// where messages go; who can read them is up to MLS.

package store

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"math"

	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
)

// GroupKind is what a group is for, numbered as on the wire.
type GroupKind int64

const (
	GroupActivity GroupKind = 1
	GroupRoom     GroupKind = 2
	GroupPlaylist GroupKind = 3
)

// Bounds of key packages and groups.
const (
	MaxKeyPackages  = 100
	MaxGroupDevices = 2000
	// MaxActivityGroups leaves room for each of an account's devices to
	// make one while the others are away. They settle on one when they
	// meet.
	MaxActivityGroups = 10
	// KeyPackageLifeMs is how long a key package is handed out. MLS
	// libraries give one a life of about 84 days, so one this old is
	// refused by the time it is used.
	KeyPackageLifeMs = 80 * dayMs
	// takenKeyPackageMs is how long a package handed out is remembered.
	takenKeyPackageMs = 7 * dayMs
)

// Names of limits groups are refused with.
const (
	LimitRoomSize        = "room_size"
	LimitOpenRooms       = "open_rooms"
	LimitSharedPlaylists = "shared_playlists"
	LimitActivityGroups  = "activity_groups"
	LimitGroupDevices    = "group_devices"
)

// GroupLimits are the limits of a plan that groups are held to.
type GroupLimits struct {
	RoomSize        int
	OpenRooms       int
	SharedPlaylists int
}

// Group is a group as its members see it.
type Group struct {
	ID        ids.ID
	Kind      GroupKind
	Owner     ids.ID
	Epoch     uint64
	Members   []ids.ID
	CreatedMs int64
}

// Commit is a commit and what it changes.
type Commit struct {
	Group   ids.ID
	Epoch   uint64
	Commit  []byte
	Added   []ids.ID
	Welcome []byte
	Removed []ids.ID
}

// ClaimedKeyPackage is a key package handed out for a device.
type ClaimedKeyPackage struct {
	Device     ids.ID
	KeyPackage []byte
}

type keyPackageRow struct {
	Hash       []byte
	KeyPackage []byte
	LastResort int64
}

type groupRow struct {
	GroupID        []byte
	Kind           int64
	OwnerAccountID []byte
	Epoch          int64
	CreatedMs      int64
	ActiveMs       int64
	CommitHash     []byte
	CommitDeviceID []byte
}

type memberRow struct {
	DeviceID    []byte
	AccountID   []byte
	MessageHash []byte
}

type groupDeviceRow struct {
	GroupID  []byte
	DeviceID []byte
}

type groupsQueries interface {
	insertKeyPackage(ctx context.Context, deviceID, hash, accountID, keyPackage []byte, lastResort, createdMs int64) error
	deleteLastResort(ctx context.Context, deviceID, keepHash []byte) error
	countKeyPackages(ctx context.Context, deviceID []byte, lastResort, sinceMs int64) (int64, error)
	nextKeyPackage(ctx context.Context, deviceID []byte, sinceMs int64) (keyPackageRow, error)
	takeKeyPackage(ctx context.Context, deviceID, hash []byte, takenMs int64) (int64, error)
	trimKeyPackages(ctx context.Context, deviceID []byte, keep int32) error
	deleteDeviceKeyPackages(ctx context.Context, deviceID []byte) error
	insertGroup(ctx context.Context, groupID []byte, kind int64, ownerAccountID []byte, createdMs int64) error
	lockGroup(ctx context.Context, groupID []byte) (groupRow, error)
	advanceGroup(ctx context.Context, groupID []byte, oldEpoch int64, commitHash, commitDeviceID []byte, activeMs int64) (int64, error)
	touchGroup(ctx context.Context, groupID []byte, activeMs int64) error
	setGroupOwner(ctx context.Context, groupID, ownerAccountID []byte) error
	deleteGroup(ctx context.Context, groupID []byte) error
	countOwnedGroups(ctx context.Context, ownerAccountID []byte, kind int64) (int64, error)
	insertGroupMember(ctx context.Context, groupID, deviceID, accountID []byte) error
	deleteGroupMember(ctx context.Context, groupID, deviceID []byte) (int64, error)
	listGroupMembers(ctx context.Context, groupID []byte) ([]memberRow, error)
	setMemberMessage(ctx context.Context, groupID, deviceID, messageHash []byte) error
	countSharedGroups(ctx context.Context, accountID, otherAccountID []byte) (int64, error)
	listDeviceGroupIDs(ctx context.Context, deviceID []byte) ([][]byte, error)
	listAccountGroupIDs(ctx context.Context, accountID []byte) ([][]byte, error)
	listGroupIDsBetween(ctx context.Context, accountID, otherAccountID []byte) ([][]byte, error)
	listGroupsWith(ctx context.Context, deviceID []byte) ([]groupRow, error)
	listMembersWith(ctx context.Context, deviceID []byte) ([]groupDeviceRow, error)
	listRoomOwners(ctx context.Context) ([][]byte, error)
	listRoomIDs(ctx context.Context, ownerAccountID []byte) ([][]byte, error)
	listIdleGroupIDs(ctx context.Context, kind, activeMs int64, maxRows int32) ([][]byte, error)
	deleteExpiredInvites(ctx context.Context, nowMs int64) (int64, error)
	deleteExpiredUsernames(ctx context.Context, nowMs int64) (int64, error)
	deleteOldFriendRequests(ctx context.Context, cutoffMs int64) (int64, error)
	deleteOldSentLetters(ctx context.Context, cutoffMs int64) (int64, error)
	deleteOldKeyPackages(ctx context.Context, createdMs, takenMs int64) (int64, error)
	deleteUnusedMailBodies(ctx context.Context, cutoffMs int64) (int64, error)
}

// PutKeyPackages stores a device's one-time key packages, keeping the newest
// MaxKeyPackages, and replaces its last-resort one when lastResort is not
// empty. A package stored before, even one handed out since, is not stored
// again.
func (d *DB) PutKeyPackages(ctx context.Context, by Actor, oneTime [][]byte, lastResort []byte) error {
	return d.actorTx(ctx, by, nil, func(t *txn, _ map[ids.ID]Account) error {
		dev := by.Device
		for _, kp := range oneTime {
			h := sha256.Sum256(kp)
			if err := t.q.insertKeyPackage(ctx, dev[:], h[:], by.Account[:], kp, 0, by.NowMs); err != nil {
				return err
			}
		}
		if err := t.q.trimKeyPackages(ctx, dev[:], MaxKeyPackages); err != nil {
			return err
		}
		if len(lastResort) == 0 {
			return nil
		}
		h := sha256.Sum256(lastResort)
		if err := t.q.deleteLastResort(ctx, dev[:], h[:]); err != nil {
			return err
		}
		return t.q.insertKeyPackage(ctx, dev[:], h[:], by.Account[:], lastResort, 1, by.NowMs)
	})
}

// KeyPackages counts a device's one-time packages and tells whether it has a
// last-resort one.
func (d *DB) KeyPackages(ctx context.Context, device ids.ID, nowMs int64) (oneTime int, lastResort bool, err error) {
	q := d.b.q()
	n, err := q.countKeyPackages(ctx, device[:], 0, nowMs-KeyPackageLifeMs)
	if err != nil {
		return 0, false, err
	}
	l, err := q.countKeyPackages(ctx, device[:], 1, nowMs-KeyPackageLifeMs)
	return int(n), l > 0, err
}

// ClaimKeyPackages hands out one key package for each active device of the
// caller's account or of a friend that has any: a one-time one, which is then
// gone, or else the last-resort one. only, when not empty, names the devices
// wanted. The caller's own device is left out.
func (d *DB) ClaimKeyPackages(ctx context.Context, by Actor, account ids.ID, only []ids.ID) ([]ClaimedKeyPackage, error) {
	var out []ClaimedKeyPackage
	err := d.actorTx(ctx, by, []ids.ID{account}, func(t *txn, _ map[ids.ID]Account) error {
		out = nil
		if account != by.Account {
			if _, err := t.q.getFriendship(ctx, by.Account[:], account[:]); err != nil {
				return err
			}
		}
		wanted := map[ids.ID]bool{}
		for _, id := range only {
			wanted[id] = true
		}
		devs, err := t.activeDevices(ctx, account)
		if err != nil {
			return err
		}
		for _, dev := range devs {
			if dev == by.Device || (len(only) > 0 && !wanted[dev]) {
				continue
			}
			kp, err := t.q.nextKeyPackage(ctx, dev[:], by.NowMs-KeyPackageLifeMs)
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			if kp.LastResort == 0 {
				if n, err := t.q.takeKeyPackage(ctx, dev[:], kp.Hash, by.NowMs); err != nil {
					return err
				} else if n != 1 {
					return ErrConflict
				}
			}
			out = append(out, ClaimedKeyPackage{Device: dev, KeyPackage: kp.KeyPackage})
		}
		return nil
	})
	return out, err
}

// lockedGroup is a group under its lock, with its members.
type lockedGroup struct {
	id         ids.ID
	kind       GroupKind
	owner      ids.ID
	epoch      uint64
	activeMs   int64
	commitHash []byte
	committer  ids.ID
	// members are in device id order.
	members []groupMember
}

type groupMember struct {
	DeviceRef
	messageHash []byte
}

func (g *lockedGroup) member(device ids.ID) *groupMember {
	for i := range g.members {
		if g.members[i].Device == device {
			return &g.members[i]
		}
	}
	return nil
}

// notice is a mail about the group itself.
func (g *lockedGroup) notice(kind MailKind, from DeviceRef) Mail {
	return Mail{Kind: kind, From: from, GroupID: g.id, GroupKind: g.kind, Epoch: g.epoch}
}

func (t *txn) lockGroup(ctx context.Context, id ids.ID) (*lockedGroup, error) {
	r, err := t.q.lockGroup(ctx, id[:])
	if err != nil {
		return nil, err
	}
	g := &lockedGroup{id: id, kind: GroupKind(r.Kind), epoch: uint64(r.Epoch), activeMs: r.ActiveMs, commitHash: r.CommitHash}
	if g.owner, err = ids.FromBytes(r.OwnerAccountID); err != nil {
		return nil, err
	}
	if g.committer, err = toOptionalID(r.CommitDeviceID); err != nil {
		return nil, err
	}
	rows, err := t.q.listGroupMembers(ctx, id[:])
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		m := groupMember{messageHash: r.MessageHash}
		if m.Device, err = ids.FromBytes(r.DeviceID); err != nil {
			return nil, err
		}
		if m.Account, err = ids.FromBytes(r.AccountID); err != nil {
			return nil, err
		}
		g.members = append(g.members, m)
	}
	return g, nil
}

// CreateGroup makes a group of one device. The same group again changes
// nothing.
func (d *DB) CreateGroup(ctx context.Context, by Actor, id ids.ID, kind GroupKind, limits func(plan string) GroupLimits) error {
	return d.actorTx(ctx, by, nil, func(t *txn, accounts map[ids.ID]Account) error {
		g, err := t.lockGroup(ctx, id)
		if err == nil {
			if g.owner == by.Account && g.kind == kind && g.member(by.Device) != nil {
				return nil
			}
			return ErrIDInUse
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		if err := t.checkOwned(ctx, by.Account, kind, limits(accounts[by.Account].Plan)); err != nil {
			return err
		}
		err = t.q.insertGroup(ctx, id[:], int64(kind), by.Account[:], by.NowMs)
		if d.b.isUnique(err) {
			return ErrIDInUse
		}
		if err != nil {
			return err
		}
		if err := t.q.insertGroupMember(ctx, id[:], by.Device[:], by.Account[:]); err != nil {
			return err
		}
		t.change.Groups = append(t.change.Groups, id)
		if kind == GroupRoom {
			t.change.Hosts = append(t.change.Hosts, by.Account)
		}
		return nil
	})
}

// checkOwned refuses one more group of a kind past an account's limit.
func (t *txn) checkOwned(ctx context.Context, account ids.ID, kind GroupKind, l GroupLimits) error {
	limit, name := MaxActivityGroups, LimitActivityGroups
	switch kind {
	case GroupRoom:
		limit, name = l.OpenRooms, LimitOpenRooms
	case GroupPlaylist:
		limit, name = l.SharedPlaylists, LimitSharedPlaylists
	}
	n, err := t.q.countOwnedGroups(ctx, account[:], int64(kind))
	if err != nil {
		return err
	}
	if n >= int64(limit) {
		return &LimitError{name}
	}
	return nil
}

// CommitGroup takes a commit of one of the owner's devices for the group's
// current epoch: it moves the group to the next epoch, changes its members,
// mails the Welcome to those added and the commit to those that stay. The
// first commit for an epoch wins; the same commit again changes nothing.
func (d *DB) CommitGroup(ctx context.Context, by Actor, c Commit, limits func(plan string) GroupLimits) error {
	err := d.commitGroup(ctx, by, c, limits)
	if errors.Is(err, ErrNotFound) && len(c.Added) > 0 {
		// An account deleted while its lock was waited for looks like a
		// missing group. Now its devices are gone too, which tells.
		err = d.commitGroup(ctx, by, c, limits)
	}
	return err
}

func (d *DB) commitGroup(ctx context.Context, by Actor, c Commit, limits func(plan string) GroupLimits) error {
	added := make(map[ids.ID]ids.ID, len(c.Added)) // device to account
	accounts := make([]ids.ID, 0, len(c.Added))
	unknown := false
	for _, dev := range c.Added {
		r, err := d.b.q().getDevice(ctx, dev[:])
		if errors.Is(err, ErrNotFound) {
			unknown = true
			continue
		}
		if err != nil {
			return err
		}
		acct, err := ids.FromBytes(r.AccountID)
		if err != nil {
			return err
		}
		added[dev] = acct
		accounts = append(accounts, acct)
	}
	removed := make(map[ids.ID]bool, len(c.Removed))
	for _, dev := range c.Removed {
		removed[dev] = true
	}
	hash := sha256.Sum256(c.Commit)
	// Locking the accounts of the added devices keeps them active, and
	// friends of the owner, until this is committed.
	return d.actorTx(ctx, by, accounts, func(t *txn, locked map[ids.ID]Account) error {
		g, err := t.lockGroup(ctx, c.Group)
		if err != nil {
			return err
		}
		if g.owner != by.Account || g.member(by.Device) == nil {
			return ErrNotAMember
		}
		if c.Epoch < math.MaxInt64 && g.epoch == c.Epoch+1 && g.committer == by.Device && subtle.ConstantTimeCompare(g.commitHash, hash[:]) == 1 {
			return nil
		}
		if c.Epoch != g.epoch {
			return ErrEpochConflict
		}
		if err := t.checkAdded(ctx, g.owner, added); unknown || errors.Is(err, ErrNotFound) {
			return ErrCannotAdd
		} else if err != nil {
			return err
		}
		from := DeviceRef{by.Account, by.Device}
		body := t.body(c.Commit)
		size := len(added)
		for _, m := range g.members {
			_, again := added[m.Device]
			switch {
			case again: // it joins anew, with the Welcome
			case removed[m.Device]:
				if _, err := t.q.deleteGroupMember(ctx, g.id[:], m.Device[:]); err != nil {
					return err
				}
				t.send(m.DeviceRef, g.notice(MailGroupEnded, from), 0, nil)
			default:
				size++
				if m.Device != by.Device {
					t.send(m.DeviceRef, g.notice(MailCommit, from), 0, body)
				}
			}
		}
		if len(added) > 0 {
			if g.kind == GroupRoom && size > limits(locked[by.Account].Plan).RoomSize {
				return &LimitError{LimitRoomSize}
			}
			if size > MaxGroupDevices {
				return &LimitError{LimitGroupDevices}
			}
			welcome := t.body(c.Welcome)
			joined := g.notice(MailWelcome, from)
			joined.Epoch = c.Epoch + 1
			for dev, acct := range added {
				if g.member(dev) == nil {
					if err := t.q.insertGroupMember(ctx, g.id[:], dev[:], acct[:]); err != nil {
						return err
					}
				}
				t.send(DeviceRef{acct, dev}, joined, 0, welcome)
			}
		}
		if len(added) > 0 || len(removed) > 0 {
			t.change.Groups = append(t.change.Groups, g.id)
		}
		n, err := t.q.advanceGroup(ctx, g.id[:], int64(g.epoch), hash[:], by.Device[:], by.NowMs)
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrEpochConflict
		}
		return nil
	})
}

// checkAdded requires every device a commit adds to be active and to belong
// to the owner or a friend of the owner.
func (t *txn) checkAdded(ctx context.Context, owner ids.ID, added map[ids.ID]ids.ID) error {
	allowed := map[ids.ID]bool{owner: true}
	for dev, acct := range added {
		if !allowed[acct] {
			if _, err := t.q.getFriendship(ctx, owner[:], acct[:]); err != nil {
				return err
			}
			allowed[acct] = true
		}
		r, err := t.q.getDevice(ctx, dev[:])
		if err != nil {
			return err
		}
		if r.Removed {
			return ErrNotFound
		}
	}
	return nil
}

// SendGroupMessage mails an application message to every member device but
// the sender's. It must be for the group's current epoch, or the members
// could not read it after the commit their mail holds before it. The same
// message again changes nothing.
func (d *DB) SendGroupMessage(ctx context.Context, by Actor, id ids.ID, epoch uint64, slot int, message []byte) error {
	hash := sha256.Sum256(message)
	return d.actorTx(ctx, by, nil, func(t *txn, _ map[ids.ID]Account) error {
		g, err := t.lockGroup(ctx, id)
		if err != nil {
			return err
		}
		me := g.member(by.Device)
		if me == nil {
			return ErrNotAMember
		}
		if subtle.ConstantTimeCompare(me.messageHash, hash[:]) == 1 {
			return nil
		}
		if epoch != g.epoch {
			return ErrEpochConflict
		}
		if err := t.q.setMemberMessage(ctx, id[:], by.Device[:], hash[:]); err != nil {
			return err
		}
		if err := t.q.touchGroup(ctx, id[:], by.NowMs); err != nil {
			return err
		}
		if len(g.members) == 1 {
			return nil
		}
		body := t.body(message)
		for _, m := range g.members {
			if m.Device != by.Device {
				t.send(m.DeviceRef, g.notice(MailMessage, me.DeviceRef), slot, body)
			}
		}
		return nil
	})
}

// SetGroupOwner hands a room or a playlist to another account with a member
// device (ErrNotFound without one), within that account's limits.
func (d *DB) SetGroupOwner(ctx context.Context, by Actor, id, owner ids.ID, limits func(plan string) GroupLimits) error {
	return d.actorTx(ctx, by, []ids.ID{owner}, func(t *txn, accounts map[ids.ID]Account) error {
		g, err := t.lockGroup(ctx, id)
		if err != nil {
			return err
		}
		if g.member(by.Device) == nil || (g.owner != by.Account && g.owner != owner) {
			return ErrNotAMember
		}
		if g.owner == owner {
			return nil
		}
		if g.kind == GroupActivity {
			return ErrNotFound // it is what one account shares; no one can take it over
		}
		has := false
		for _, m := range g.members {
			has = has || m.Account == owner
		}
		if !has {
			return ErrNotFound
		}
		l := limits(accounts[owner].Plan)
		if err := t.checkOwned(ctx, owner, g.kind, l); err != nil {
			return err
		}
		if g.kind == GroupRoom && len(g.members) > l.RoomSize {
			return &LimitError{LimitRoomSize}
		}
		if err := t.q.setGroupOwner(ctx, id[:], owner[:]); err != nil {
			return err
		}
		for _, m := range g.members {
			if m.Device != by.Device {
				t.send(m.DeviceRef, g.notice(MailOwnerChanged, DeviceRef{Account: owner}), 0, nil)
			}
		}
		if g.kind == GroupRoom {
			t.change.Hosts = append(t.change.Hosts, owner)
		}
		return nil
	})
}

// LeaveGroup takes the caller's device out of a group, if it is in it.
func (d *DB) LeaveGroup(ctx context.Context, by Actor, id ids.ID) error {
	return d.actorTx(ctx, by, nil, func(t *txn, _ map[ids.ID]Account) error {
		g, err := t.lockGroup(ctx, id)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		return t.takeOut(ctx, g, func(m groupMember) bool { return m.Device == by.Device }, by.Account, false)
	})
}

// EndGroup deletes a group on behalf of one of its owner's devices, if it is
// there.
func (d *DB) EndGroup(ctx context.Context, by Actor, id ids.ID) error {
	return d.actorTx(ctx, by, nil, func(t *txn, _ map[ids.ID]Account) error {
		g, err := t.lockGroup(ctx, id)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if g.owner != by.Account {
			return ErrNotAMember
		}
		return t.endGroup(ctx, g, by.Account)
	})
}

// endGroup deletes a locked group and tells the devices still in it, but the
// one that asked. from is the account it is told as, or zero.
func (t *txn) endGroup(ctx context.Context, g *lockedGroup, from ids.ID) error {
	for _, m := range g.members {
		if m.Device != t.change.By {
			t.send(m.DeviceRef, g.notice(MailGroupEnded, DeviceRef{Account: from}), 0, nil)
		}
	}
	t.change.Groups = append(t.change.Groups, g.id)
	return t.q.deleteGroup(ctx, g.id[:])
}

// takeOut takes the devices gone picks out of a locked group and tells the
// owner's, which then commit their leaves away. from is the account they
// belong to, or zero when that is being deleted; with tell they are told
// too. A room or activity group its owner has no device left in ends, since
// nobody could commit to it again; a playlist waits for the owner, whose
// devices make it again under another id.
func (t *txn) takeOut(ctx context.Context, g *lockedGroup, gone func(groupMember) bool, from ids.ID, tell bool) error {
	var out, left, owners []groupMember
	for _, m := range g.members {
		if !gone(m) {
			left = append(left, m)
			if m.Account == g.owner {
				owners = append(owners, m)
			}
			continue
		}
		if _, err := t.q.deleteGroupMember(ctx, g.id[:], m.Device[:]); err != nil {
			return err
		}
		if tell {
			t.send(m.DeviceRef, g.notice(MailGroupEnded, DeviceRef{Account: from}), 0, nil)
		}
		out = append(out, m)
	}
	if len(out) == 0 {
		return nil
	}
	t.change.Groups = append(t.change.Groups, g.id)
	g.members = left
	if len(left) == 0 || (len(owners) == 0 && g.kind != GroupPlaylist) {
		return t.endGroup(ctx, g, from)
	}
	tellTo := make([]DeviceRef, 0, len(owners))
	for _, m := range owners {
		tellTo = append(tellTo, m.DeviceRef)
	}
	if len(owners) == 0 {
		devs, err := t.activeDevices(ctx, g.owner)
		if err != nil {
			return err
		}
		for _, dev := range devs {
			tellTo = append(tellTo, DeviceRef{g.owner, dev})
		}
	}
	for _, o := range tellTo {
		for _, m := range out {
			t.send(o, g.notice(MailMemberLeft, DeviceRef{Account: from, Device: m.Device}), 0, nil)
		}
	}
	return nil
}

// eachGroup locks groups in id order and runs fn on those still there.
func (t *txn) eachGroup(ctx context.Context, rows [][]byte, err error, fn func(*lockedGroup) error) error {
	if err != nil {
		return err
	}
	list, err := toIDs(rows)
	if err != nil {
		return err
	}
	for _, id := range sorted(list) {
		g, err := t.lockGroup(ctx, id)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if err := fn(g); err != nil {
			return err
		}
	}
	return nil
}

// partGroups takes each account's devices out of the groups the other owns.
func (t *txn) partGroups(ctx context.Context, a, b ids.ID) error {
	rows, err := t.q.listGroupIDsBetween(ctx, a[:], b[:])
	return t.eachGroup(ctx, rows, err, func(g *lockedGroup) error {
		out := a
		if g.owner == a {
			out = b
		}
		return t.takeOut(ctx, g, func(m groupMember) bool { return m.Account == out }, out, true)
	})
}

// dropDevice deletes what a removed device had: its key packages, its place
// in groups and its mail.
func (t *txn) dropDevice(ctx context.Context, account, device ids.ID) error {
	if err := t.q.deleteDeviceKeyPackages(ctx, device[:]); err != nil {
		return err
	}
	rows, err := t.q.listDeviceGroupIDs(ctx, device[:])
	err = t.eachGroup(ctx, rows, err, func(g *lockedGroup) error {
		return t.takeOut(ctx, g, func(m groupMember) bool { return m.Device == device }, account, false)
	})
	t.box(device).wipe = true
	return err
}

// leaveGroups ends the groups an account owns and takes its devices out of
// the others, before it is deleted.
func (t *txn) leaveGroups(ctx context.Context, account ids.ID) error {
	rows, err := t.q.listAccountGroupIDs(ctx, account[:])
	return t.eachGroup(ctx, rows, err, func(g *lockedGroup) error {
		if g.owner != account {
			return t.takeOut(ctx, g, func(m groupMember) bool { return m.Account == account }, ids.ID{}, false)
		}
		return t.endGroup(ctx, g, ids.ID{})
	})
}

// Groups lists the groups a device is in.
func (d *DB) Groups(ctx context.Context, device ids.ID) ([]Group, error) {
	q := d.b.q()
	rows, err := q.listGroupsWith(ctx, device[:])
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	out := make([]Group, len(rows))
	at := make(map[ids.ID]int, len(rows))
	for i, r := range rows {
		g := Group{Kind: GroupKind(r.Kind), Epoch: uint64(r.Epoch), CreatedMs: r.CreatedMs}
		if g.ID, err = ids.FromBytes(r.GroupID); err != nil {
			return nil, err
		}
		if g.Owner, err = ids.FromBytes(r.OwnerAccountID); err != nil {
			return nil, err
		}
		out[i] = g
		at[g.ID] = i
	}
	members, err := q.listMembersWith(ctx, device[:])
	if err != nil {
		return nil, err
	}
	for _, r := range members {
		id, err := ids.FromBytes(r.GroupID)
		if err != nil {
			return nil, err
		}
		dev, err := ids.FromBytes(r.DeviceID)
		if err != nil {
			return nil, err
		}
		if i, ok := at[id]; ok {
			out[i].Members = append(out[i].Members, dev)
		}
	}
	return out, nil
}

// GroupMembers lists the devices of a group; none when there is no such
// group.
func (d *DB) GroupMembers(ctx context.Context, id ids.ID) ([]DeviceRef, error) {
	rows, err := d.b.q().listGroupMembers(ctx, id[:])
	if err != nil {
		return nil, err
	}
	out := make([]DeviceRef, len(rows))
	for i, r := range rows {
		if out[i].Account, err = ids.FromBytes(r.AccountID); err != nil {
			return nil, err
		}
		if out[i].Device, err = ids.FromBytes(r.DeviceID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// RoomOwners lists the accounts that own a room.
func (d *DB) RoomOwners(ctx context.Context) ([]ids.ID, error) {
	rows, err := d.b.q().listRoomOwners(ctx)
	if err != nil {
		return nil, err
	}
	return toIDs(rows)
}

// EndRooms ends the rooms of an account whose devices are all gone.
func (d *DB) EndRooms(ctx context.Context, owner ids.ID, nowMs int64) error {
	rows, err := d.b.q().listRoomIDs(ctx, owner[:])
	if err != nil {
		return err
	}
	return d.endGroups(ctx, rows, nowMs, func(g *lockedGroup) bool { return g.kind == GroupRoom && g.owner == owner })
}

// endGroups ends each group that is still as due wants it.
func (d *DB) endGroups(ctx context.Context, rows [][]byte, nowMs int64, due func(*lockedGroup) bool) error {
	for _, id := range rows {
		err := d.changeTx(ctx, ids.ID{}, nowMs, func(t *txn) error {
			return t.eachGroup(ctx, [][]byte{id}, nil, func(g *lockedGroup) error {
				if !due(g) {
					return nil
				}
				return t.endGroup(ctx, g, ids.ID{})
			})
		})
		if err != nil {
			return err
		}
	}
	return nil
}
