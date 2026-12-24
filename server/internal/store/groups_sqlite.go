// Key package and group queries for SQLite; see groups.go.

package store

import (
	"context"

	"github.com/Ivorisnoob/koda-cloud/server/internal/store/sqlite/sqlitedb"
)

func (s sqliteQueries) insertKeyPackage(ctx context.Context, deviceID, hash, accountID, keyPackage []byte, lastResort, createdMs int64) error {
	return s.q.InsertKeyPackage(ctx, sqlitedb.InsertKeyPackageParams{DeviceID: deviceID, Hash: hash, AccountID: accountID, KeyPackage: keyPackage, LastResort: lastResort, CreatedMs: createdMs})
}

func (s sqliteQueries) deleteLastResort(ctx context.Context, deviceID, keepHash []byte) error {
	return s.q.DeleteLastResort(ctx, sqlitedb.DeleteLastResortParams{DeviceID: deviceID, KeepHash: keepHash})
}

func (s sqliteQueries) countKeyPackages(ctx context.Context, deviceID []byte, lastResort, sinceMs int64) (int64, error) {
	v, err := s.q.CountKeyPackages(ctx, sqlitedb.CountKeyPackagesParams{DeviceID: deviceID, LastResort: lastResort, SinceMs: sinceMs})
	return v, notFound(err)
}

func (s sqliteQueries) nextKeyPackage(ctx context.Context, deviceID []byte, sinceMs int64) (keyPackageRow, error) {
	r, err := s.q.NextKeyPackage(ctx, sqlitedb.NextKeyPackageParams{DeviceID: deviceID, SinceMs: sinceMs})
	return keyPackageRow(r), notFound(err)
}

func (s sqliteQueries) takeKeyPackage(ctx context.Context, deviceID, hash []byte, takenMs int64) (int64, error) {
	return s.q.TakeKeyPackage(ctx, sqlitedb.TakeKeyPackageParams{TakenMs: nullInt(takenMs), NoBytes: []byte{}, DeviceID: deviceID, Hash: hash})
}

func (s sqliteQueries) trimKeyPackages(ctx context.Context, deviceID []byte, keep int32) error {
	return s.q.TrimKeyPackages(ctx, sqlitedb.TrimKeyPackagesParams{DeviceID: deviceID, Keep: int64(keep)})
}

func (s sqliteQueries) deleteDeviceKeyPackages(ctx context.Context, deviceID []byte) error {
	return s.q.DeleteDeviceKeyPackages(ctx, deviceID)
}

func (s sqliteQueries) insertGroup(ctx context.Context, groupID []byte, kind int64, ownerAccountID []byte, createdMs int64) error {
	return s.q.InsertGroup(ctx, sqlitedb.InsertGroupParams{GroupID: groupID, Kind: kind, OwnerAccountID: ownerAccountID, CreatedMs: createdMs})
}

func (s sqliteQueries) lockGroup(ctx context.Context, groupID []byte) (groupRow, error) {
	r, err := s.q.LockGroup(ctx, groupID)
	return groupRow(r), notFound(err)
}

func (s sqliteQueries) advanceGroup(ctx context.Context, groupID []byte, oldEpoch int64, commitHash, commitDeviceID []byte, activeMs int64) (int64, error) {
	return s.q.AdvanceGroup(ctx, sqlitedb.AdvanceGroupParams{ActiveMs: activeMs, CommitHash: commitHash, CommitDeviceID: commitDeviceID, GroupID: groupID, OldEpoch: oldEpoch})
}

func (s sqliteQueries) touchGroup(ctx context.Context, groupID []byte, activeMs int64) error {
	return s.q.TouchGroup(ctx, sqlitedb.TouchGroupParams{ActiveMs: activeMs, GroupID: groupID})
}

func (s sqliteQueries) setGroupOwner(ctx context.Context, groupID, ownerAccountID []byte) error {
	return s.q.SetGroupOwner(ctx, sqlitedb.SetGroupOwnerParams{OwnerAccountID: ownerAccountID, GroupID: groupID})
}

func (s sqliteQueries) deleteGroup(ctx context.Context, groupID []byte) error {
	return s.q.DeleteGroup(ctx, groupID)
}

func (s sqliteQueries) countOwnedGroups(ctx context.Context, ownerAccountID []byte, kind int64) (int64, error) {
	v, err := s.q.CountOwnedGroups(ctx, sqlitedb.CountOwnedGroupsParams{OwnerAccountID: ownerAccountID, Kind: kind})
	return v, notFound(err)
}

func (s sqliteQueries) insertGroupMember(ctx context.Context, groupID, deviceID, accountID []byte) error {
	return s.q.InsertGroupMember(ctx, sqlitedb.InsertGroupMemberParams{GroupID: groupID, DeviceID: deviceID, AccountID: accountID})
}

func (s sqliteQueries) deleteGroupMember(ctx context.Context, groupID, deviceID []byte) (int64, error) {
	return s.q.DeleteGroupMember(ctx, sqlitedb.DeleteGroupMemberParams{GroupID: groupID, DeviceID: deviceID})
}

func (s sqliteQueries) listGroupMembers(ctx context.Context, groupID []byte) ([]memberRow, error) {
	rows, err := s.q.ListGroupMembers(ctx, groupID)
	return mapRows(rows, err, func(r sqlitedb.ListGroupMembersRow) memberRow { return memberRow(r) })
}

func (s sqliteQueries) setMemberMessage(ctx context.Context, groupID, deviceID, messageHash []byte) error {
	return s.q.SetMemberMessage(ctx, sqlitedb.SetMemberMessageParams{MessageHash: messageHash, GroupID: groupID, DeviceID: deviceID})
}

func (s sqliteQueries) countSharedGroups(ctx context.Context, accountID, otherAccountID []byte) (int64, error) {
	v, err := s.q.CountSharedGroups(ctx, sqlitedb.CountSharedGroupsParams{AccountID: accountID, OtherAccountID: otherAccountID})
	return v, notFound(err)
}

func (s sqliteQueries) listDeviceGroupIDs(ctx context.Context, deviceID []byte) ([][]byte, error) {
	return s.q.ListDeviceGroupIDs(ctx, deviceID)
}

func (s sqliteQueries) listAccountGroupIDs(ctx context.Context, accountID []byte) ([][]byte, error) {
	return s.q.ListAccountGroupIDs(ctx, accountID)
}

func (s sqliteQueries) listGroupIDsBetween(ctx context.Context, accountID, otherAccountID []byte) ([][]byte, error) {
	return s.q.ListGroupIDsBetween(ctx, sqlitedb.ListGroupIDsBetweenParams{AccountID: accountID, OtherAccountID: otherAccountID})
}

func (s sqliteQueries) listGroupsWith(ctx context.Context, deviceID []byte) ([]groupRow, error) {
	rows, err := s.q.ListGroupsWith(ctx, deviceID)
	return mapRows(rows, err, func(r sqlitedb.MlsGroup) groupRow { return groupRow(r) })
}

func (s sqliteQueries) listMembersWith(ctx context.Context, deviceID []byte) ([]groupDeviceRow, error) {
	rows, err := s.q.ListMembersWith(ctx, deviceID)
	return mapRows(rows, err, func(r sqlitedb.ListMembersWithRow) groupDeviceRow { return groupDeviceRow(r) })
}

func (s sqliteQueries) listRoomOwners(ctx context.Context) ([][]byte, error) {
	return s.q.ListRoomOwners(ctx)
}

func (s sqliteQueries) listRoomIDs(ctx context.Context, ownerAccountID []byte) ([][]byte, error) {
	return s.q.ListRoomIDs(ctx, ownerAccountID)
}

func (s sqliteQueries) listIdleGroupIDs(ctx context.Context, kind, activeMs int64, maxRows int32) ([][]byte, error) {
	return s.q.ListIdleGroupIDs(ctx, sqlitedb.ListIdleGroupIDsParams{Kind: kind, ActiveMs: activeMs, MaxRows: int64(maxRows)})
}

func (s sqliteQueries) deleteExpiredInvites(ctx context.Context, nowMs int64) (int64, error) {
	return s.q.DeleteExpiredInvites(ctx, nowMs)
}

func (s sqliteQueries) deleteExpiredUsernames(ctx context.Context, nowMs int64) (int64, error) {
	return s.q.DeleteExpiredUsernames(ctx, nullInt(nowMs))
}

func (s sqliteQueries) deleteOldFriendRequests(ctx context.Context, cutoffMs int64) (int64, error) {
	return s.q.DeleteOldFriendRequests(ctx, cutoffMs)
}

func (s sqliteQueries) deleteOldSentLetters(ctx context.Context, cutoffMs int64) (int64, error) {
	return s.q.DeleteOldSentLetters(ctx, cutoffMs)
}

func (s sqliteQueries) deleteOldKeyPackages(ctx context.Context, createdMs, takenMs int64) (int64, error) {
	return s.q.DeleteOldKeyPackages(ctx, sqlitedb.DeleteOldKeyPackagesParams{CreatedMs: createdMs, TakenMs: nullInt(takenMs)})
}

func (s sqliteQueries) deleteUnusedMailBodies(ctx context.Context, cutoffMs int64) (int64, error) {
	return s.q.DeleteUnusedMailBodies(ctx, cutoffMs)
}
