package httpapi

import (
	"crypto/sha256"
	"net/http"
	"net/url"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/friends"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

// Bounds of spec/v1/friends.md.
const (
	// maxSealed bounds a sealed hello and a sealed letter.
	maxSealed     = 64 << 10
	maxBodySealed = maxSealed + 1<<10

	inviteSecretSize = 32
	inviteLife       = 7 * 24 * time.Hour
	maxInviteLife    = 30 * 24 * time.Hour
	maxInviteUses    = 20
)

// actor is the device a request comes from, for the store to check again
// under its locks.
func (a *api) actor(r *http.Request) store.Actor {
	s := sessionOf(r.Context())
	return store.Actor{Account: s.AccountID, Device: s.DeviceID, SessionHash: s.TokenHash, NowMs: a.Now().UnixMilli()}
}

func (a *api) friendLimit(plan string) int {
	_, p := a.Plans.For(plan)
	return p.Friends
}

// pathID reads an id from the path. A malformed one names nothing.
func pathID(r *http.Request, name string) (ids.ID, error) {
	id, err := ids.Parse(r.PathValue(name))
	if err != nil {
		return ids.ID{}, apierr.New(apierr.NotFound, name)
	}
	return id, nil
}

// bodyID reads an id a client names or chose. The zero one is nobody's.
func bodyID(b []byte, name string) (ids.ID, error) {
	id, err := ids.FromBytes(b)
	if err != nil || id.IsZero() {
		return ids.ID{}, apierr.New(apierr.Malformed, name)
	}
	return id, nil
}

// queryValue reads the one query parameter a route takes. Anything else in
// the query is an error, never silently ignored.
func queryValue(r *http.Request, name string) (string, bool, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q) > 1 || (len(q) == 1 && len(q[name]) != 1) {
		return "", false, apierr.New(apierr.Malformed, "query")
	}
	if len(q) == 0 {
		return "", false, nil
	}
	return q[name][0], true, nil
}

func checkSealed(b []byte) error {
	if len(b) == 0 || len(b) > maxSealed {
		return apierr.New(apierr.Malformed, "sealed size")
	}
	return nil
}

// PUT /v1/card
func (a *api) putCard(r *http.Request, body []byte) (proto.Message, int, error) {
	var req cloudv1.PutCardRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	by := a.actor(r)
	c := store.Card{Card: req.GetCard().GetCard(), Signature: req.GetCard().GetSignature()}
	err := a.DB.PutCard(r.Context(), by, c, func(aik, genesis []byte) error {
		return friends.CheckCard(req.GetCard(), by.Account, aik, genesis)
	})
	return nil, http.StatusNoContent, err
}

// cardOf answers an account's card with its hand-overs.
func (a *api) cardOf(r *http.Request, account ids.ID) (proto.Message, int, error) {
	c, links, err := a.DB.Card(r.Context(), account)
	if err != nil {
		return nil, 0, err
	}
	removals := make([]friends.Removal, len(links))
	for i, l := range links {
		removals[i] = friends.Removal{Seq: l.Seq, Payload: l.Payload}
	}
	handovers, err := friends.Handovers(c.Card, removals)
	if err != nil {
		return nil, 0, err
	}
	return &cloudv1.CardResponse{
		Card:      &cloudv1.SignedCard{Card: c.Card, Signature: c.Signature},
		Handovers: handovers,
	}, http.StatusOK, nil
}

// PUT /v1/username
func (a *api) setUsername(r *http.Request, body []byte) (proto.Message, int, error) {
	var req cloudv1.SetUsernameRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	name := req.GetUsername()
	if !friends.ValidUsername(name) {
		return nil, 0, apierr.New(apierr.Malformed, "username")
	}
	if friends.Reserved(name) {
		return nil, 0, apierr.New(apierr.UsernameTaken, "reserved")
	}
	return nil, http.StatusNoContent, a.DB.SetUsername(r.Context(), a.actor(r), name)
}

// DELETE /v1/username
func (a *api) deleteUsername(r *http.Request, _ []byte) (proto.Message, int, error) {
	return nil, http.StatusNoContent, a.DB.ReleaseUsername(r.Context(), a.actor(r))
}

// POST /v1/usernames/lookup
func (a *api) lookupUsername(r *http.Request, body []byte) (proto.Message, int, error) {
	var req cloudv1.LookupUsernameRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	if !friends.ValidUsername(req.GetUsername()) {
		return nil, 0, apierr.New(apierr.Malformed, "username")
	}
	account, err := a.DB.AccountByUsername(r.Context(), sessionOf(r.Context()).AccountID, req.GetUsername())
	if err != nil {
		return nil, 0, err
	}
	return a.cardOf(r, account)
}

// POST /v1/invites
func (a *api) createInvite(r *http.Request, body []byte) (proto.Message, int, error) {
	var req cloudv1.CreateInviteRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	id, err := bodyID(req.GetInviteId(), "invite id")
	if err != nil {
		return nil, 0, err
	}
	if len(req.GetSecretHash()) != sha256.Size {
		return nil, 0, apierr.New(apierr.Malformed, "secret hash size")
	}
	valid, uses := req.GetValidMs(), req.GetUses()
	if valid == 0 {
		valid = inviteLife.Milliseconds()
	}
	if uses == 0 {
		uses = 1
	}
	if valid < 0 || valid > maxInviteLife.Milliseconds() || uses > maxInviteUses {
		return nil, 0, apierr.New(apierr.Malformed, "invite's life or uses")
	}
	by := a.actor(r)
	return nil, http.StatusNoContent, a.DB.CreateInvite(r.Context(), by, store.NewInvite{
		ID: id, SecretHash: req.GetSecretHash(), ExpiresMs: by.NowMs + valid, Uses: int(uses),
	})
}

// GET /v1/invites/{id}
func (a *api) getInvite(r *http.Request, _ []byte) (proto.Message, int, error) {
	id, err := pathID(r, "id")
	if err != nil {
		return nil, 0, err
	}
	account, err := a.DB.Inviter(r.Context(), sessionOf(r.Context()).AccountID, id, a.Now().UnixMilli())
	if err != nil {
		return nil, 0, err
	}
	return a.cardOf(r, account)
}

// DELETE /v1/invites/{id}
func (a *api) deleteInvite(r *http.Request, _ []byte) (proto.Message, int, error) {
	id, err := pathID(r, "id")
	if err != nil {
		return nil, 0, err
	}
	return nil, http.StatusNoContent, a.DB.DeleteInvite(r.Context(), a.actor(r), id)
}

// POST /v1/friend-requests
func (a *api) requestFriend(r *http.Request, body []byte) (proto.Message, int, error) {
	var req cloudv1.FriendRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	by := a.actor(r)
	id, err := bodyID(req.GetRequestId(), "request id")
	if err != nil {
		return nil, 0, err
	}
	to, err := bodyID(req.GetToAccountId(), "account id")
	if err != nil {
		return nil, 0, err
	}
	if to == by.Account {
		return nil, 0, apierr.New(apierr.Malformed, "request to oneself")
	}
	if err := checkSealed(req.GetSealed()); err != nil {
		return nil, 0, err
	}
	ask := store.NewFriendRequest{ID: id, To: to, Sealed: req.GetSealed()}
	switch how := req.GetBy().(type) {
	case *cloudv1.FriendRequest_Invite:
		invite, err := bodyID(how.Invite.GetInviteId(), "invite id")
		if err != nil {
			return nil, 0, err
		}
		if len(how.Invite.GetSecret()) != inviteSecretSize {
			return nil, 0, apierr.New(apierr.Malformed, "secret size")
		}
		hash := sha256.Sum256(how.Invite.GetSecret())
		ask.Invite = &store.InviteProof{ID: invite, SecretHash: hash[:]}
	case *cloudv1.FriendRequest_Username:
		if !friends.ValidUsername(how.Username) {
			return nil, 0, apierr.New(apierr.Malformed, "username")
		}
		ask.Username = how.Username
	default:
		return nil, 0, apierr.New(apierr.Malformed, "neither invite nor username")
	}
	now, err := a.DB.RequestFriend(r.Context(), by, ask, a.friendLimit)
	if err != nil {
		return nil, 0, err
	}
	return &cloudv1.FriendRequestResponse{Friends: now}, http.StatusOK, nil
}

// POST /v1/friend-requests/{id}/accept
func (a *api) acceptFriend(r *http.Request, body []byte) (proto.Message, int, error) {
	id, err := pathID(r, "id")
	if err != nil {
		return nil, 0, err
	}
	var req cloudv1.AcceptFriendRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	if err := checkSealed(req.GetSealed()); err != nil {
		return nil, 0, err
	}
	return nil, http.StatusNoContent, a.DB.AcceptFriend(r.Context(), a.actor(r), id, req.GetSealed(), a.friendLimit)
}

// DELETE /v1/friend-requests/{id}: declines a request or withdraws one.
func (a *api) dropFriendRequest(r *http.Request, _ []byte) (proto.Message, int, error) {
	id, err := pathID(r, "id")
	if err != nil {
		return nil, 0, err
	}
	return nil, http.StatusNoContent, a.DB.DropFriendRequest(r.Context(), a.actor(r), id)
}

// GET /v1/friends
func (a *api) getFriends(r *http.Request, _ []byte) (proto.Message, int, error) {
	s, now := sessionOf(r.Context()), a.Now().UnixMilli()
	f, err := a.DB.Friends(r.Context(), s.AccountID, now)
	if err != nil {
		return nil, 0, err
	}
	packages, last, err := a.DB.KeyPackages(r.Context(), s.DeviceID, now)
	if err != nil {
		return nil, 0, err
	}
	groups, err := a.DB.Groups(r.Context(), s.DeviceID)
	if err != nil {
		return nil, 0, err
	}
	out := &cloudv1.FriendsInfo{
		Username: f.Username, HasCard: f.HasCard, BlockedAccountIds: wireIDs(f.Blocked),
		KeyPackages: uint32(packages), LastResort: last,
	}
	for _, x := range f.Friends {
		out.Friends = append(out.Friends, &cloudv1.Friend{
			AccountId: x.Account.Bytes(), SinceMs: x.SinceMs, Username: x.Username, HeadSeq: x.HeadSeq, SealedHello: x.Hello,
		})
	}
	for _, x := range f.Incoming {
		out.Incoming = append(out.Incoming, &cloudv1.IncomingRequest{
			RequestId: x.ID.Bytes(), FromAccountId: x.From.Bytes(), FromUsername: x.FromUsername, Sealed: x.Sealed, CreatedMs: x.CreatedMs,
		})
	}
	for _, x := range f.Outgoing {
		out.Outgoing = append(out.Outgoing, &cloudv1.OutgoingRequest{
			RequestId: x.ID.Bytes(), ToAccountId: x.To.Bytes(), ToUsername: x.ToUsername, CreatedMs: x.CreatedMs,
		})
	}
	for _, x := range f.Invites {
		out.Invites = append(out.Invites, &cloudv1.Invite{
			InviteId: x.ID.Bytes(), CreatedMs: x.CreatedMs, ExpiresMs: x.ExpiresMs, UsesLeft: uint32(x.UsesLeft),
		})
	}
	for _, g := range groups {
		out.Groups = append(out.Groups, &cloudv1.GroupInfo{
			GroupId: g.ID.Bytes(), Kind: cloudv1.GroupKind(g.Kind), OwnerAccountId: g.Owner.Bytes(),
			Epoch: g.Epoch, MemberDeviceIds: wireIDs(g.Members), CreatedMs: g.CreatedMs,
		})
	}
	return out, http.StatusOK, nil
}

func wireIDs(in []ids.ID) [][]byte {
	out := make([][]byte, len(in))
	for i, id := range in {
		out[i] = id.Bytes()
	}
	return out
}

// PUT /v1/friends/{account_id}/hello
func (a *api) putHello(r *http.Request, body []byte) (proto.Message, int, error) {
	friend, err := pathID(r, "account_id")
	if err != nil {
		return nil, 0, err
	}
	var req cloudv1.PutHelloRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	if err := checkSealed(req.GetSealed()); err != nil {
		return nil, 0, err
	}
	return nil, http.StatusNoContent, a.DB.SetHello(r.Context(), a.actor(r), friend, req.GetSealed())
}

// GET /v1/friends/{account_id}/chain?after=<seq>: a friend's chain, or that
// of someone in the same group.
func (a *api) getFriendChain(r *http.Request, _ []byte) (proto.Message, int, error) {
	account, err := pathID(r, "account_id")
	if err != nil {
		return nil, 0, err
	}
	ok, err := a.DB.MayReadChain(r.Context(), sessionOf(r.Context()).AccountID, account)
	if err != nil {
		return nil, 0, err
	}
	if !ok {
		return nil, 0, apierr.New(apierr.NotFound, "no friend")
	}
	return a.chainPage(r, account)
}

// DELETE /v1/friends/{account_id}?block=true
func (a *api) deleteFriend(r *http.Request, _ []byte) (proto.Message, int, error) {
	other, err := pathID(r, "account_id")
	if err != nil {
		return nil, 0, err
	}
	block, given, err := queryValue(r, "block")
	if err != nil {
		return nil, 0, err
	}
	if given && block != "true" && block != "false" {
		return nil, 0, apierr.New(apierr.Malformed, "block")
	}
	by := a.actor(r)
	if other == by.Account {
		return nil, 0, apierr.New(apierr.Malformed, "oneself")
	}
	return nil, http.StatusNoContent, a.DB.Unfriend(r.Context(), by, other, block == "true")
}

// DELETE /v1/blocks/{account_id}
func (a *api) deleteBlock(r *http.Request, _ []byte) (proto.Message, int, error) {
	other, err := pathID(r, "account_id")
	if err != nil {
		return nil, 0, err
	}
	return nil, http.StatusNoContent, a.DB.Unblock(r.Context(), a.actor(r), other)
}
