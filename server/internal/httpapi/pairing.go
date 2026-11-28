package httpapi

import (
	"math"
	"net/http"
	"net/url"

	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/auth"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/limits"
	"github.com/Ivorisnoob/koda-cloud/server/internal/pairing"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

// maxBodyPairingMessage is one message plus its framing.
const maxBodyPairingMessage = pairing.MaxMessage + 64

// mailboxOf reads the mailbox id from the path and the participant token
// from the Authorization header. Either one missing or malformed is
// not_found, like a wrong token: a caller that is not a participant learns
// nothing about the mailbox.
func mailboxOf(r *http.Request) (ids.ID, []byte, error) {
	id, err := ids.Parse(r.PathValue("id"))
	if err != nil {
		return ids.ID{}, nil, apierr.New(apierr.NotFound, "mailbox id")
	}
	hash, ok := auth.ParseBearer(r.Header.Get("Authorization"))
	if !ok {
		return ids.ID{}, nil, apierr.New(apierr.NotFound, "participant token")
	}
	return id, hash, nil
}

// limitMailbox applies the per-mailbox rate limit, keyed by the mailbox id
// in the path. A malformed id is left for the handler to refuse.
func (a *api) limitMailbox(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, err := ids.Parse(r.PathValue("id")); err == nil {
			if ok, wait := a.Limits.Allow(limits.Mailbox, id.String(), a.Now()); !ok {
				writeError(w, r, apierr.RateLimit(wait))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// POST /v1/pairing
func (a *api) openPairing(r *http.Request, body []byte) (proto.Message, int, error) {
	var req cloudv1.OpenPairingRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	o, err := a.Pairing.Open(r.Context())
	if err != nil {
		return nil, 0, err
	}
	return &cloudv1.OpenPairingResponse{
		MailboxId: o.ID.Bytes(), Token: o.Token, Code: o.Code, ExpiresMs: o.Expires.UnixMilli(),
	}, http.StatusCreated, nil
}

// POST /v1/pairing/join
func (a *api) joinPairing(r *http.Request, body []byte) (proto.Message, int, error) {
	var req cloudv1.JoinPairingRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	var (
		j   pairing.Joined
		err error
	)
	switch code, raw := req.GetCode(), req.GetMailboxId(); {
	case code != "" && raw == nil:
		if !pairing.ValidCode(code) {
			return nil, 0, apierr.New(apierr.Malformed, "code")
		}
		j, err = a.Pairing.JoinByCode(r.Context(), code, req.GetToken())
	case code == "" && raw != nil:
		id, idErr := ids.FromBytes(raw)
		if idErr != nil {
			return nil, 0, apierr.New(apierr.Malformed, "mailbox id")
		}
		j, err = a.Pairing.Join(r.Context(), id, req.GetToken())
	default:
		return nil, 0, apierr.New(apierr.Malformed, "code or mailbox id")
	}
	if err != nil {
		return nil, 0, err
	}
	return &cloudv1.JoinPairingResponse{MailboxId: j.ID.Bytes(), Token: j.Token, ExpiresMs: j.Expires.UnixMilli()}, http.StatusOK, nil
}

// PUT /v1/pairing/{id}/messages
func (a *api) postPairingMessage(r *http.Request, body []byte) (proto.Message, int, error) {
	id, token, err := mailboxOf(r)
	if err != nil {
		return nil, 0, err
	}
	var req cloudv1.PostPairingMessageRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	n, err := a.Pairing.Post(r.Context(), id, token, req.GetSeq(), req.GetBody())
	if err != nil {
		return nil, 0, err
	}
	return &cloudv1.PostPairingMessageResponse{N: uint32(n)}, http.StatusOK, nil
}

// GET /v1/pairing/{id}/messages?after=<n>
func (a *api) getPairingMessages(r *http.Request, _ []byte) (proto.Message, int, error) {
	id, token, err := mailboxOf(r)
	if err != nil {
		return nil, 0, err
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q) > 1 || (len(q) == 1 && len(q["after"]) != 1) {
		return nil, 0, apierr.New(apierr.Malformed, "query")
	}
	after := uint64(0)
	if v, ok := q["after"]; ok {
		n, ok := parseSeq(v[0])
		if !ok || n > math.MaxUint32 {
			return nil, 0, apierr.New(apierr.Malformed, "after")
		}
		after = n
	}
	v, err := a.Pairing.Messages(r.Context(), id, token, uint32(after))
	if err != nil {
		return nil, 0, err
	}
	resp := &cloudv1.GetPairingMessagesResponse{PeerJoined: v.PeerJoined, ExpiresMs: v.ExpiresMs}
	for _, m := range v.Messages {
		resp.Messages = append(resp.Messages, &cloudv1.PairingMessage{N: uint32(m.N), Body: m.Body})
	}
	return resp, http.StatusOK, nil
}

// DELETE /v1/pairing/{id}
func (a *api) closePairing(r *http.Request, _ []byte) (proto.Message, int, error) {
	id, token, err := mailboxOf(r)
	if err != nil {
		return nil, 0, err
	}
	if err := a.Pairing.Close(r.Context(), id, token); err != nil {
		return nil, 0, err
	}
	return nil, http.StatusNoContent, nil
}
