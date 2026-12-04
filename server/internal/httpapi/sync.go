package httpapi

import (
	"net/http"
	"net/url"

	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
	"github.com/Ivorisnoob/koda-cloud/server/internal/syncstore"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

// maxBodyAck holds MaxAcks heads with room.
const maxBodyAck = 256 << 10

// limitAccount applies a per-account rate limit after authentication.
func (a *api) limitAccount(name string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := sessionOf(r.Context())
		if ok, wait := a.Limits.Allow(name, s.AccountID.String(), a.Now()); !ok {
			writeError(w, r, apierr.RateLimit(wait))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func wireHeads(heads []store.FeedHead) []*cloudv1.FeedHead {
	out := make([]*cloudv1.FeedHead, len(heads))
	for i, h := range heads {
		out[i] = &cloudv1.FeedHead{DeviceId: h.DeviceID.Bytes(), Collection: h.Collection, Seq: h.Seq}
	}
	return out
}

// POST /v1/sync/push
func (a *api) pushOps(r *http.Request, body []byte) (proto.Message, int, error) {
	s := sessionOf(r.Context())
	var req cloudv1.PushRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	ops := make([]store.NewOp, len(req.GetOps()))
	for i, op := range req.GetOps() {
		ops[i] = store.NewOp{Collection: op.GetCollection(), Seq: op.GetSeq(), Epoch: op.GetEpoch(), Ciphertext: op.GetCiphertext()}
	}
	heads, err := a.Sync.Push(r.Context(), s.AccountID, s.DeviceID, s.TokenHash, ops, a.Now().UnixMilli())
	if err != nil {
		return nil, 0, err
	}
	a.Live.SyncHint(s.AccountID, s.DeviceID)
	return &cloudv1.PushResponse{Heads: wireHeads(heads)}, http.StatusOK, nil
}

// GET /v1/sync/pull?cursor=<c>
func (a *api) pullOps(r *http.Request, _ []byte) (proto.Message, int, error) {
	s := sessionOf(r.Context())
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q) > 1 || (len(q) == 1 && len(q["cursor"]) != 1) {
		return nil, 0, apierr.New(apierr.Malformed, "query")
	}
	cursor := ""
	if v, ok := q["cursor"]; ok {
		cursor = v[0]
	}
	ops, next, more, err := a.Sync.Pull(r.Context(), s.AccountID, s.DeviceID, cursor)
	if err != nil {
		return nil, 0, err
	}
	resp := &cloudv1.PullResponse{Cursor: next, HasMore: more}
	for _, op := range ops {
		resp.Ops = append(resp.Ops, &cloudv1.PulledOp{
			DeviceId: op.DeviceID.Bytes(), Collection: op.Collection, Seq: op.Seq,
			Epoch: op.Epoch, Ciphertext: op.Ciphertext, ReceivedMs: op.ReceivedMs,
		})
	}
	return resp, http.StatusOK, nil
}

// POST /v1/sync/ack
func (a *api) ackOps(r *http.Request, body []byte) (proto.Message, int, error) {
	s := sessionOf(r.Context())
	var req cloudv1.AckRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	heads := make([]store.FeedHead, len(req.GetHeads()))
	for i, h := range req.GetHeads() {
		id, err := ids.FromBytes(h.GetDeviceId())
		if err != nil {
			return nil, 0, apierr.New(apierr.Malformed, "device id")
		}
		heads[i] = store.FeedHead{DeviceID: id, Collection: h.GetCollection(), Seq: h.GetSeq()}
	}
	if err := a.Sync.Ack(r.Context(), s.AccountID, s.DeviceID, heads, a.Now().UnixMilli()); err != nil {
		return nil, 0, err
	}
	return nil, http.StatusNoContent, nil
}

// maxBodySnapshot holds MaxSnapshotHeads heads with room.
const maxBodySnapshot = 256 << 10

// maxBodyPart is one snapshot part plus framing.
const maxBodyPart = syncstore.PartSize + 64

// snapshotPath reads {id} and {n} from a snapshot part path. Either one
// malformed is not_found: there is no such part.
func snapshotPath(r *http.Request) (ids.ID, uint32, error) {
	id, err := ids.Parse(r.PathValue("id"))
	if err != nil {
		return ids.ID{}, 0, apierr.New(apierr.NotFound, "snapshot id")
	}
	n, ok := parseSeq(r.PathValue("n"))
	if !ok || n == 0 || n > syncstore.MaxSnapshotParts {
		return ids.ID{}, 0, apierr.New(apierr.NotFound, "part number")
	}
	return id, uint32(n), nil
}

func toHeads(in []*cloudv1.FeedHead, collection string) ([]store.FeedHead, error) {
	out := make([]store.FeedHead, len(in))
	for i, h := range in {
		id, err := ids.FromBytes(h.GetDeviceId())
		if err != nil {
			return nil, apierr.New(apierr.Malformed, "device id")
		}
		out[i] = store.FeedHead{DeviceID: id, Collection: collection, Seq: h.GetSeq()}
	}
	return out, nil
}

// POST /v1/sync/snapshots
func (a *api) createSnapshot(r *http.Request, body []byte) (proto.Message, int, error) {
	s := sessionOf(r.Context())
	var req cloudv1.CreateSnapshotRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	if len(req.GetHeads()) > syncstore.MaxSnapshotHeads {
		return nil, 0, apierr.New(apierr.Malformed, "heads")
	}
	heads, err := toHeads(req.GetHeads(), req.GetCollection())
	if err != nil {
		return nil, 0, err
	}
	id, expires, err := a.Sync.CreateSnapshot(r.Context(), s.AccountID, s.DeviceID, s.TokenHash,
		req.GetCollection(), req.GetEpoch(), heads, req.GetSize(), req.GetParts(), a.Now())
	if err != nil {
		return nil, 0, err
	}
	return &cloudv1.CreateSnapshotResponse{SnapshotId: id.Bytes(), ExpiresMs: expires.UnixMilli()}, http.StatusCreated, nil
}

// PUT /v1/sync/snapshots/{id}/parts/{n}
func (a *api) putSnapshotPart(r *http.Request, body []byte) (proto.Message, int, error) {
	s := sessionOf(r.Context())
	id, n, err := snapshotPath(r)
	if err != nil {
		return nil, 0, err
	}
	var req cloudv1.SnapshotPart
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	complete, err := a.Sync.PutPart(r.Context(), s.AccountID, s.DeviceID, s.TokenHash, id, n, req.GetData(), a.Now())
	if err != nil {
		return nil, 0, err
	}
	return &cloudv1.PutSnapshotPartResponse{Complete: complete}, http.StatusOK, nil
}

// GET /v1/sync/snapshots?collection=<c>
func (a *api) listSnapshots(r *http.Request, _ []byte) (proto.Message, int, error) {
	s := sessionOf(r.Context())
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q) > 1 || (len(q) == 1 && len(q["collection"]) != 1) {
		return nil, 0, apierr.New(apierr.Malformed, "query")
	}
	collection := ""
	if v, ok := q["collection"]; ok {
		collection = v[0]
		if collection == "" {
			return nil, 0, apierr.New(apierr.Malformed, "collection")
		}
	}
	snaps, err := a.Sync.Snapshots(r.Context(), s.AccountID, collection)
	if err != nil {
		return nil, 0, err
	}
	resp := &cloudv1.ListSnapshotsResponse{}
	for _, sn := range snaps {
		resp.Snapshots = append(resp.Snapshots, &cloudv1.SnapshotInfo{
			SnapshotId: sn.ID.Bytes(), DeviceId: sn.DeviceID.Bytes(), Collection: sn.Collection, Epoch: sn.Epoch,
			Heads: wireHeads(sn.Heads), Size: uint64(sn.Size), Parts: uint32(sn.Parts),
			CreatedMs: sn.CreatedMs, CompletedMs: sn.CompletedMs,
		})
	}
	return resp, http.StatusOK, nil
}

// GET /v1/sync/snapshots/{id}/parts/{n}
func (a *api) getSnapshotPart(r *http.Request, _ []byte) (proto.Message, int, error) {
	s := sessionOf(r.Context())
	id, n, err := snapshotPath(r)
	if err != nil {
		return nil, 0, err
	}
	data, err := a.Sync.Part(r.Context(), s.AccountID, id, n)
	if err != nil {
		return nil, 0, err
	}
	return &cloudv1.SnapshotPart{Data: data}, http.StatusOK, nil
}
