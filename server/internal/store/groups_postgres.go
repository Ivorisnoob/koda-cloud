// Key package and group queries for PostgreSQL; see groups.go.

package store

import (
	"context"

	"github.com/Ivorisnoob/koda-cloud/server/internal/store/postgres/pgdb"
)

func (s pgQueries) insertKeyPackage(ctx context.Context, deviceID, hash, accountID, keyPackage []byte, lastResort, createdMs int64) error {
	return s.q.InsertKeyPackage(ctx, pgdb.InsertKeyPackageParams{DeviceID: deviceID, Hash: hash, AccountID: accountID, KeyPackage: keyPackage, LastResort: lastResort, CreatedMs: createdMs})
}

func (s pgQueries) deleteLastResort(ctx context.Context, deviceID, keepHash []byte) error {
	return s.q.DeleteLastResort(ctx, pgdb.DeleteLastResortParams{DeviceID: deviceID, KeepHash: keepHash})
}

func (s pgQueries) countKeyPackages(ctx context.Context, deviceID []byte, lastResort, sinceMs int64) (int64, error) {
	v, err := s.q.CountKeyPackages(ctx, pgdb.CountKeyPackagesParams{DeviceID: deviceID, LastResort: lastResort, SinceMs: sinceMs})
	return v, pgNotFound(err)
}

func (s pgQueries) nextKeyPackage(ctx context.Context, deviceID []byte, sinceMs int64) (keyPackageRow, error) {
	r, err := s.q.NextKeyPackage(ctx, pgdb.NextKeyPackageParams{DeviceID: deviceID, SinceMs: sinceMs})
	return keyPackageRow(r), pgNotFound(err)
}

func (s pgQueries) takeKeyPackage(ctx context.Context, deviceID, hash []byte, takenMs int64) (int64, error) {
	return s.q.TakeKeyPackage(ctx, pgdb.TakeKeyPackageParams{TakenMs: pgInt8(takenMs), NoBytes: []byte{}, DeviceID: deviceID, Hash: hash})
}

func (s pgQueries) trimKeyPackages(ctx context.Context, deviceID []byte, keep int32) error {
	return s.q.TrimKeyPackages(ctx, pgdb.TrimKeyPackagesParams{DeviceID: deviceID, Keep: keep})
}

func (s pgQueries) deleteDeviceKeyPackages(ctx context.Context, deviceID []byte) error {
	return s.q.DeleteDeviceKeyPackages(ctx, deviceID)
}

func (s pgQueries) insertGroup(ctx context.Context, groupID []byte, kind int64, ownerAccountID []byte, createdMs int64) error {
	return s.q.InsertGroup(ctx, pgdb.InsertGroupParams{GroupID: groupID, Kind: kind, OwnerAccountID: ownerAccountID, CreatedMs: createdMs})
}

func (s pgQueries) lockGroup(ctx context.Context, groupID []byte) (groupRow, error) {
	r, err := s.q.LockGroup(ctx, groupID)
	return groupRow(r), pgNotFound(err)
}

func (s pgQueries) advanceGroup(ctx context.Context, groupID []byte, oldEpoch int64, commitHash, commitDeviceID []byte, activeMs int64) (int64, error) {
	return s.q.AdvanceGroup(ctx, pgdb.AdvanceGroupParams{ActiveMs: activeMs, CommitHash: commitHash, CommitDeviceID: commitDeviceID, GroupID: groupID, OldEpoch: oldEpoch})
}

func (s pgQueries) touchGroup(ctx context.Context, groupID []byte, activeMs int64) error {
	return s.q.TouchGroup(ctx, pgdb.TouchGroupParams{ActiveMs: activeMs, GroupID: groupID})
}

func (s pgQueries) setGroupOwner(ctx context.Context, groupID, ownerAccountID []byte) error {
	return s.q.SetGroupOwner(ctx, pgdb.SetGroupOwnerParams{OwnerAccountID: ownerAccountID, GroupID: groupID})
}

func (s pgQueries) deleteGroup(ctx context.Context, groupID []byte) error {
	return s.q.DeleteGroup(ctx, groupID)
}

func (s pgQueries) countOwnedGroups(ctx context.Context, ownerAccountID []byte, kind int64) (int64, error) {
	v, err := s.q.CountOwnedGroups(ctx, pgdb.CountOwnedGroupsParams{OwnerAccountID: ownerAccountID, Kind: kind})
	return v, pgNotFound(err)
}

func (s pgQueries) insertGroupMember(ctx context.Context, groupID, deviceID, accountID []byte) error {
	return s.q.InsertGroupMember(ctx, pgdb.InsertGroupMemberParams{GroupID: groupID, DeviceID: deviceID, AccountID: accountID})
}

func (s pgQueries) deleteGroupMember(ctx context.Context, groupID, deviceID []byte) (int64, error) {
	return s.q.DeleteGroupMember(ctx, pgdb.DeleteGroupMemberParams{GroupID: groupID, DeviceID: deviceID})
}

func (s pgQueries) listGroupMembers(ctx context.Context, groupID []byte) ([]memberRow, error) {
	rows, err := s.q.ListGroupMembers(ctx, groupID)
	return mapRows(rows, err, func(r pgdb.ListGroupMembersRow) memberRow { return memberRow(r) })
}

func (s pgQueries) setMemberMessage(ctx context.Context, groupID, deviceID, messageHash []byte) error {
	return s.q.SetMemberMessage(ctx, pgdb.SetMemberMessageParams{MessageHash: messageHash, GroupID: groupID, DeviceID: deviceID})
}

func (s pgQueries) countSharedGroups(ctx context.Context, accountID, otherAccountID []byte) (int64, error) {
	v, err := s.q.CountSharedGroups(ctx, pgdb.CountSharedGroupsParams{AccountID: accountID, OtherAccountID: otherAccountID})
	return v, pgNotFound(err)
}

func (s pgQueries) listDeviceGroupIDs(ctx context.Context, deviceID []byte) ([][]byte, error) {
	return s.q.ListDeviceGroupIDs(ctx, deviceID)
}

func (s pgQueries) listAccountGroupIDs(ctx context.Context, accountID []byte) ([][]byte, error) {
	return s.q.ListAccountGroupIDs(ctx, accountID)
}

func (s pgQueries) listGroupIDsBetween(ctx context.Context, accountID, otherAccountID []byte) ([][]byte, error) {
	return s.q.ListGroupIDsBetween(ctx, pgdb.ListGroupIDsBetweenParams{AccountID: accountID, OtherAccountID: otherAccountID})
}

func (s pgQueries) listGroupsWith(ctx context.Context, deviceID []byte) ([]groupRow, error) {
	rows, err := s.q.ListGroupsWith(ctx, deviceID)
	return mapRows(rows, err, func(r pgdb.MlsGroup) groupRow { return groupRow(r) })
}

func (s pgQueries) listMembersWith(ctx context.Context, deviceID []byte) ([]groupDeviceRow, error) {
	rows, err := s.q.ListMembersWith(ctx, deviceID)
	return mapRows(rows, err, func(r pgdb.ListMembersWithRow) groupDeviceRow { return groupDeviceRow(r) })
}

func (s pgQueries) listRoomOwners(ctx context.Context) ([][]byte, error) {
	return s.q.ListRoomOwners(ctx)
}

func (s pgQueries) listRoomIDs(ctx context.Context, ownerAccountID []byte) ([][]byte, error) {
	return s.q.ListRoomIDs(ctx, ownerAccountID)
}

func (s pgQueries) listIdleGroupIDs(ctx context.Context, kind, activeMs int64, maxRows int32) ([][]byte, error) {
	return s.q.ListIdleGroupIDs(ctx, pgdb.ListIdleGroupIDsParams{Kind: kind, ActiveMs: activeMs, MaxRows: maxRows})
}

func (s pgQueries) deleteExpiredInvites(ctx context.Context, nowMs int64) (int64, error) {
	return s.q.DeleteExpiredInvites(ctx, nowMs)
}

func (s pgQueries) deleteExpiredUsernames(ctx context.Context, nowMs int64) (int64, error) {
	return s.q.DeleteExpiredUsernames(ctx, pgInt8(nowMs))
}

func (s pgQueries) deleteOldFriendRequests(ctx context.Context, cutoffMs int64) (int64, error) {
	return s.q.DeleteOldFriendRequests(ctx, cutoffMs)
}

func (s pgQueries) deleteOldSentLetters(ctx context.Context, cutoffMs int64) (int64, error) {
	return s.q.DeleteOldSentLetters(ctx, cutoffMs)
}

func (s pgQueries) deleteOldKeyPackages(ctx context.Context, createdMs, takenMs int64) (int64, error) {
	return s.q.DeleteOldKeyPackages(ctx, pgdb.DeleteOldKeyPackagesParams{CreatedMs: createdMs, TakenMs: pgInt8(takenMs)})
}

func (s pgQueries) deleteUnusedMailBodies(ctx context.Context, cutoffMs int64) (int64, error) {
	return s.q.DeleteUnusedMailBodies(ctx, cutoffMs)
}
