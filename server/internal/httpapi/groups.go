package httpapi

import (
	"net/http"

	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

// Bounds of the MLS messages the server stores (spec/v1/friends.md). It
// never looks inside them.
const (
	maxKeyPackage   = 4 << 10
	maxCommit       = 256 << 10
	maxWelcome      = 512 << 10
	maxGroupMessage = 64 << 10
	maxCommitDevs   = 1000
	maxSlot         = 15

	maxBodyKeyPackages  = (store.MaxKeyPackages+1)*(maxKeyPackage+16) + 1<<10
	maxBodyCommit       = maxCommit + maxWelcome + 2*maxCommitDevs*(ids.Size+2) + 1<<10
	maxBodyGroupMessage = maxGroupMessage + 1<<10
	maxBodyClaim        = maxCommitDevs*(ids.Size+2) + 1<<10
)

func (a *api) groupLimits(plan string) store.GroupLimits {
	_, p := a.Plans.For(plan)
	return store.GroupLimits{RoomSize: p.RoomSize, OpenRooms: p.OpenRooms, SharedPlaylists: p.SharedPlaylists}
}

// deviceIDs reads a list of distinct device ids of at most maxCommitDevs.
func deviceIDs(in [][]byte) ([]ids.ID, error) {
	if len(in) > maxCommitDevs {
		return nil, apierr.New(apierr.Malformed, "devices count")
	}
	out := make([]ids.ID, len(in))
	seen := make(map[ids.ID]bool, len(in))
	for i, b := range in {
		id, err := bodyID(b, "device id")
		if err != nil {
			return nil, err
		}
		if seen[id] {
			return nil, apierr.New(apierr.Malformed, "device id repeated")
		}
		seen[id] = true
		out[i] = id
	}
	return out, nil
}

// POST /v1/mls/key-packages
func (a *api) putKeyPackages(r *http.Request, body []byte) (proto.Message, int, error) {
	var req cloudv1.PutKeyPackagesRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	if len(req.GetOneTime()) > store.MaxKeyPackages {
		return nil, 0, apierr.New(apierr.Malformed, "key packages count")
	}
	for _, kp := range req.GetOneTime() {
		if len(kp) == 0 || len(kp) > maxKeyPackage {
			return nil, 0, apierr.New(apierr.Malformed, "key package size")
		}
	}
	if len(req.GetLastResort()) > maxKeyPackage {
		return nil, 0, apierr.New(apierr.Malformed, "key package size")
	}
	return nil, http.StatusNoContent, a.DB.PutKeyPackages(r.Context(), a.actor(r), req.GetOneTime(), req.GetLastResort())
}

// POST /v1/mls/key-packages/claim
func (a *api) claimKeyPackages(r *http.Request, body []byte) (proto.Message, int, error) {
	var req cloudv1.ClaimKeyPackagesRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	account, err := bodyID(req.GetAccountId(), "account id")
	if err != nil {
		return nil, 0, err
	}
	only, err := deviceIDs(req.GetDeviceIds())
	if err != nil {
		return nil, 0, err
	}
	claimed, err := a.DB.ClaimKeyPackages(r.Context(), a.actor(r), account, only)
	if err != nil {
		return nil, 0, err
	}
	resp := &cloudv1.ClaimKeyPackagesResponse{}
	for _, c := range claimed {
		resp.Packages = append(resp.Packages, &cloudv1.ClaimedKeyPackage{DeviceId: c.Device.Bytes(), KeyPackage: c.KeyPackage})
	}
	return resp, http.StatusOK, nil
}

// POST /v1/mls/groups
func (a *api) createGroup(r *http.Request, body []byte) (proto.Message, int, error) {
	var req cloudv1.CreateGroupRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	id, err := bodyID(req.GetGroupId(), "group id")
	if err != nil {
		return nil, 0, err
	}
	kind := store.GroupKind(req.GetKind())
	if kind < store.GroupActivity || kind > store.GroupPlaylist {
		return nil, 0, apierr.New(apierr.Malformed, "group kind")
	}
	return nil, http.StatusNoContent, a.DB.CreateGroup(r.Context(), a.actor(r), id, kind, a.groupLimits)
}

// POST /v1/mls/groups/{id}/commit
func (a *api) commitGroup(r *http.Request, body []byte) (proto.Message, int, error) {
	id, err := pathID(r, "id")
	if err != nil {
		return nil, 0, err
	}
	var req cloudv1.CommitRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	by := a.actor(r)
	c := store.Commit{Group: id, Epoch: req.GetEpoch(), Commit: req.GetCommit(), Welcome: req.GetWelcome()}
	if len(c.Commit) == 0 || len(c.Commit) > maxCommit {
		return nil, 0, apierr.New(apierr.Malformed, "commit size")
	}
	if c.Added, err = deviceIDs(req.GetAddedDeviceIds()); err != nil {
		return nil, 0, err
	}
	if c.Removed, err = deviceIDs(req.GetRemovedDeviceIds()); err != nil {
		return nil, 0, err
	}
	if len(c.Welcome) > maxWelcome || (len(c.Added) > 0) != (len(c.Welcome) > 0) {
		return nil, 0, apierr.New(apierr.Malformed, "welcome")
	}
	for _, list := range [][]ids.ID{c.Added, c.Removed} {
		for _, dev := range list {
			if dev == by.Device {
				return nil, 0, apierr.New(apierr.Malformed, "committer added or removed")
			}
		}
	}
	return nil, http.StatusNoContent, a.DB.CommitGroup(r.Context(), by, c, a.groupLimits)
}

// POST /v1/mls/groups/{id}/messages
func (a *api) sendGroupMessage(r *http.Request, body []byte) (proto.Message, int, error) {
	id, err := pathID(r, "id")
	if err != nil {
		return nil, 0, err
	}
	var req cloudv1.GroupMessageRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	if n := len(req.GetMessage()); n == 0 || n > maxGroupMessage {
		return nil, 0, apierr.New(apierr.Malformed, "message size")
	}
	if req.GetSlot() > maxSlot {
		return nil, 0, apierr.New(apierr.Malformed, "slot")
	}
	return nil, http.StatusNoContent, a.DB.SendGroupMessage(r.Context(), a.actor(r), id, req.GetEpoch(), int(req.GetSlot()), req.GetMessage())
}

// PUT /v1/mls/groups/{id}/owner
func (a *api) setGroupOwner(r *http.Request, body []byte) (proto.Message, int, error) {
	id, err := pathID(r, "id")
	if err != nil {
		return nil, 0, err
	}
	var req cloudv1.SetGroupOwnerRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	owner, err := bodyID(req.GetAccountId(), "account id")
	if err != nil {
		return nil, 0, err
	}
	return nil, http.StatusNoContent, a.DB.SetGroupOwner(r.Context(), a.actor(r), id, owner, a.groupLimits)
}

// DELETE /v1/mls/groups/{id}/members/me
func (a *api) leaveGroup(r *http.Request, _ []byte) (proto.Message, int, error) {
	id, err := pathID(r, "id")
	if err != nil {
		return nil, 0, err
	}
	return nil, http.StatusNoContent, a.DB.LeaveGroup(r.Context(), a.actor(r), id)
}

// DELETE /v1/mls/groups/{id}
func (a *api) endGroup(r *http.Request, _ []byte) (proto.Message, int, error) {
	id, err := pathID(r, "id")
	if err != nil {
		return nil, 0, err
	}
	return nil, http.StatusNoContent, a.DB.EndGroup(r.Context(), a.actor(r), id)
}
