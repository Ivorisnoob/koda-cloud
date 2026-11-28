package httpapi

import (
	"net/http"
	"net/url"

	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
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
