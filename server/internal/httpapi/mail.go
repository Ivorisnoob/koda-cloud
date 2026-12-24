package httpapi

import (
	"net/http"

	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

const (
	// maxLetterCopies is how many devices one letter goes to.
	maxLetterCopies = 100
	// maxBodyLetter holds every copy at its largest, with its device id and
	// framing. It is the largest body the server takes.
	maxBodyLetter = maxLetterCopies*(maxSealed+64) + 1<<10
)

// POST /v1/letters
func (a *api) sendLetter(r *http.Request, body []byte) (proto.Message, int, error) {
	var req cloudv1.SendLetterRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	by := a.actor(r)
	id, err := bodyID(req.GetLetterId(), "letter id")
	if err != nil {
		return nil, 0, err
	}
	to, err := bodyID(req.GetToAccountId(), "account id")
	if err != nil {
		return nil, 0, err
	}
	if n := len(req.GetCopies()); n == 0 || n > maxLetterCopies {
		return nil, 0, apierr.New(apierr.Malformed, "copies count")
	}
	copies := make([]store.LetterCopy, len(req.GetCopies()))
	seen := map[ids.ID]bool{by.Device: true} // no copy to itself, or two to one device
	for i, c := range req.GetCopies() {
		dev, err := bodyID(c.GetToDeviceId(), "device id")
		if err != nil {
			return nil, 0, err
		}
		if seen[dev] {
			return nil, 0, apierr.New(apierr.Malformed, "device id repeated")
		}
		seen[dev] = true
		if err := checkSealed(c.GetSealed()); err != nil {
			return nil, 0, err
		}
		copies[i] = store.LetterCopy{Device: dev, Sealed: c.GetSealed()}
	}
	return nil, http.StatusNoContent, a.DB.SendLetter(r.Context(), by, id, to, copies)
}

// GET /v1/mail?after=<n>
func (a *api) getMail(r *http.Request, _ []byte) (proto.Message, int, error) {
	v, given, err := queryValue(r, "after")
	if err != nil {
		return nil, 0, err
	}
	after := uint64(0)
	if given {
		var ok bool
		if after, ok = parseSeq(v); !ok {
			return nil, 0, apierr.New(apierr.Malformed, "after")
		}
	}
	mail, more, err := a.DB.Mail(r.Context(), sessionOf(r.Context()).DeviceID, after)
	if err != nil {
		return nil, 0, err
	}
	resp := &cloudv1.GetMailResponse{HasMore: more}
	for _, m := range mail {
		resp.Mail = append(resp.Mail, &cloudv1.Mail{
			N: m.N, Kind: cloudv1.MailKind(m.Kind),
			FromAccountId: wireOptional(m.From.Account), FromDeviceId: wireOptional(m.From.Device),
			LetterId: wireOptional(m.LetterID), GroupId: wireOptional(m.GroupID), GroupKind: cloudv1.GroupKind(m.GroupKind),
			Epoch: m.Epoch, Body: m.Body, ReceivedMs: m.ReceivedMs,
		})
	}
	return resp, http.StatusOK, nil
}

// wireOptional leaves out an id that does not apply.
func wireOptional(id ids.ID) []byte {
	if id.IsZero() {
		return nil
	}
	return id.Bytes()
}

// POST /v1/mail/ack
func (a *api) ackMail(r *http.Request, body []byte) (proto.Message, int, error) {
	var req cloudv1.AckMailRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	return nil, http.StatusNoContent, a.DB.AckMail(r.Context(), sessionOf(r.Context()).DeviceID, req.GetN())
}
