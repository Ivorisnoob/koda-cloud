package httpapi

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain/chaintest"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/live"
	"github.com/Ivorisnoob/koda-cloud/server/internal/sig"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

// person is an account with one device, a session and a card.
type person struct {
	e       *env
	acct    *chaintest.Account
	dev     *chaintest.Device
	tok     string
	genesis []byte
}

func (e *env) person(label string) *person {
	e.t.Helper()
	acct, dev := e.createAccount(label)
	tok, _ := e.login(acct, dev)
	p := &person{e: e, acct: acct, dev: dev, tok: tok, genesis: acct.AIKPublic()}
	want(e.t, p.putCard(), 204, "")
	return p
}

func (p *person) call(method, path string, in, out proto.Message) resp {
	p.e.t.Helper()
	return p.e.call(method, path, p.tok, in, out)
}

func (p *person) id() []byte { return p.acct.ID.Bytes() }

func (p *person) card() *cloudv1.AccountCard {
	return &cloudv1.AccountCard{
		AccountId: p.id(), GenesisAik: p.genesis, AxkPublic: chaintest.X25519Key("axk/" + p.acct.ID.String()).PublicKey().Bytes(),
		Aik: p.acct.AIKPublic(), ChainSeq: p.acct.Seq,
	}
}

func signCard(c *cloudv1.AccountCard, key ed25519.PrivateKey) *cloudv1.PutCardRequest {
	b := chaintest.Marshal(c)
	return &cloudv1.PutCardRequest{Card: &cloudv1.SignedCard{Card: b, Signature: sig.Sign(key, sig.ContextAccountCard, b)}}
}

func (p *person) putCard() resp {
	p.e.t.Helper()
	return p.call("PUT", "/v1/card", signCard(p.card(), p.acct.AIK), nil)
}

func (p *person) friends() *cloudv1.FriendsInfo {
	p.e.t.Helper()
	var f cloudv1.FriendsInfo
	want(p.e.t, p.call("GET", "/v1/friends", nil, &f), 200, "")
	return &f
}

func (p *person) mail() []*cloudv1.Mail {
	p.e.t.Helper()
	var m cloudv1.GetMailResponse
	want(p.e.t, p.call("GET", "/v1/mail", nil, &m), 200, "")
	return m.Mail
}

// befriend makes two people friends by an invite.
func befriend(a, b *person) {
	a.e.t.Helper()
	id, secret := ids.New().Bytes(), sha256Sum(ids.New().Bytes())
	want(a.e.t, a.call("POST", "/v1/invites", &cloudv1.CreateInviteRequest{InviteId: id, SecretHash: sha256Sum(secret)}, nil), 204, "")
	var out cloudv1.FriendRequestResponse
	want(a.e.t, b.call("POST", "/v1/friend-requests", &cloudv1.FriendRequest{RequestId: ids.New().Bytes(), ToAccountId: a.id(), Sealed: []byte("hello"),
		By: &cloudv1.FriendRequest_Invite{Invite: &cloudv1.InviteProof{InviteId: id, Secret: secret}}}, &out), 200, "")
	if !out.Friends {
		a.e.t.Fatal("an invite did not make friends at once")
	}
}

func byName(to *person, name string) *cloudv1.FriendRequest {
	return &cloudv1.FriendRequest{RequestId: ids.New().Bytes(), ToAccountId: to.id(), Sealed: []byte("hello"),
		By: &cloudv1.FriendRequest_Username{Username: name}}
}

func at(format string, id []byte) string { return strings.Replace(format, "{}", idText(id), 1) }

func TestCard(t *testing.T) {
	e := newEnv(t, noLimits)
	a, b := e.person("card/a"), e.person("card/b")
	want(t, a.call("PUT", "/v1/username", &cloudv1.SetUsernameRequest{Username: "anna"}, nil), 204, "")

	other := chaintest.Ed25519Key("card/other")
	bad := map[string]struct {
		edit func(*cloudv1.AccountCard)
		key  ed25519.PrivateKey
		code apierr.Code
	}{
		"another account":     {func(c *cloudv1.AccountCard) { c.AccountId = b.id() }, a.acct.AIK, apierr.Malformed},
		"another genesis key": {func(c *cloudv1.AccountCard) { c.GenesisAik = other.Public().(ed25519.PublicKey) }, a.acct.AIK, apierr.Malformed},
		"a key not in force":  {func(c *cloudv1.AccountCard) { c.Aik = other.Public().(ed25519.PublicKey) }, other, apierr.Malformed},
		"a weak exchange key": {func(c *cloudv1.AccountCard) { c.AxkPublic = make([]byte, 32) }, a.acct.AIK, apierr.Malformed},
		"another's signature": {func(*cloudv1.AccountCard) {}, other, apierr.BadSignature},
	}
	for name, x := range bad {
		c := a.card()
		x.edit(c)
		if r := a.call("PUT", "/v1/card", signCard(c, x.key), nil); r.code != 400 || r.errCode() != x.code {
			t.Errorf("card with %s: %d %s", name, r.code, r.body)
		}
	}

	lookup := &cloudv1.LookupUsernameRequest{Username: "anna"}
	var got cloudv1.CardResponse
	want(t, b.call("POST", "/v1/usernames/lookup", lookup, &got), 200, "")
	if len(got.Handovers) != 0 {
		t.Fatalf("hand-overs with no removal: %v", got.Handovers)
	}

	// Two removals later the first card no longer counts, and the new one
	// comes with both hand-overs, which lead from the first key to its own.
	for _, label := range []string{"card/second", "card/third"} {
		d := chaintest.NewDevice(label)
		want(t, a.call("POST", "/v1/chain", &cloudv1.AppendChainRequest{Link: a.acct.Add(d)}, nil), 200, "")
		rm := a.acct.Remove(d)
		want(t, a.call("POST", "/v1/chain", &cloudv1.AppendChainRequest{Link: rm, WrappedRecoveryBundle: chaintest.Bundle(rm),
			KeyUpdates: chaintest.KeyUpdates(rm, []ids.ID{a.dev.ID})}, nil), 200, "")
	}
	if a.friends().HasCard {
		t.Fatal("a card signed by a retired key still counts")
	}
	want(t, b.call("POST", "/v1/usernames/lookup", lookup, nil), 404, apierr.NotFound)
	want(t, a.putCard(), 204, "")
	got.Reset()
	want(t, b.call("POST", "/v1/usernames/lookup", lookup, &got), 200, "")
	key := a.genesis
	for _, h := range got.Handovers {
		msg := chain.HandoverMessage(a.acct.ID, h.Seq, chain.Hash(h.PrevHash), h.OldAik, h.NewAik)
		if !bytes.Equal(h.OldAik, key) || !sig.Verify(h.OldAik, sig.ContextAIKHandover, msg, h.HandoverSignature) ||
			!sig.Verify(h.NewAik, sig.ContextAIKPossession, msg, h.PossessionSignature) {
			t.Fatalf("hand-over %v", h)
		}
		key = h.NewAik
	}
	if len(got.Handovers) != 2 || !bytes.Equal(key, a.acct.AIKPublic()) || !sig.Verify(key, sig.ContextAccountCard, got.Card.Card, got.Card.Signature) {
		t.Fatalf("card %v", &got)
	}
}

func TestUsernames(t *testing.T) {
	e := newEnv(t, noLimits)
	a, b := e.person("name/a"), e.person("name/b")
	bare, first := e.createAccount("name/bare")
	bareTok, _ := e.login(bare, first)

	name := func(p *person, n string) resp {
		return p.call("PUT", "/v1/username", &cloudv1.SetUsernameRequest{Username: n}, nil)
	}
	for _, n := range []string{"", "ab", "1abc", "_abc", "Anna", "an na", "anna-b", "ännä", strings.Repeat("a", 21)} {
		want(t, name(a, n), 400, apierr.Malformed)
		want(t, a.call("POST", "/v1/usernames/lookup", &cloudv1.LookupUsernameRequest{Username: n}, nil), 400, apierr.Malformed)
	}
	want(t, name(a, "admin"), 409, apierr.UsernameTaken)
	want(t, e.call("PUT", "/v1/username", bareTok, &cloudv1.SetUsernameRequest{Username: "bare"}, nil), 404, apierr.NotFound)

	want(t, name(a, "anna_1"), 204, "")
	want(t, name(a, "anna_1"), 204, "")
	want(t, name(b, "anna_1"), 409, apierr.UsernameTaken)
	want(t, name(a, "anna_2"), 204, "")
	want(t, name(b, "anna_1"), 409, apierr.UsernameTaken) // held
	if got := a.friends().Username; got != "anna_2" {
		t.Fatalf("username %q", got)
	}
	want(t, a.call("DELETE", "/v1/username", nil, nil), 204, "")
	want(t, a.call("DELETE", "/v1/username", nil, nil), 204, "")
	want(t, b.call("POST", "/v1/usernames/lookup", &cloudv1.LookupUsernameRequest{Username: "anna_2"}, nil), 404, apierr.NotFound)
}

func TestFriendRequests(t *testing.T) {
	e := newEnv(t, noLimits)
	a, b, c := e.person("req/a"), e.person("req/b"), e.person("req/c")
	want(t, a.call("PUT", "/v1/username", &cloudv1.SetUsernameRequest{Username: "anna"}, nil), 204, "")

	bad := byName(a, "anna")
	bad.By = nil
	want(t, b.call("POST", "/v1/friend-requests", bad, nil), 400, apierr.Malformed)
	bad = byName(a, "anna")
	bad.Sealed = make([]byte, maxSealed+1)
	want(t, b.call("POST", "/v1/friend-requests", bad, nil), 400, apierr.Malformed)
	want(t, a.call("POST", "/v1/friend-requests", byName(a, "anna"), nil), 400, apierr.Malformed)
	want(t, b.call("POST", "/v1/friend-requests", byName(c, "anna"), nil), 404, apierr.NotFound)

	req := byName(a, "anna")
	for range 2 {
		var out cloudv1.FriendRequestResponse
		want(t, b.call("POST", "/v1/friend-requests", req, &out), 200, "")
		if out.Friends {
			t.Fatal("friends without an answer")
		}
	}
	in := a.friends().Incoming
	if len(in) != 1 || !bytes.Equal(in[0].RequestId, req.RequestId) || !bytes.Equal(in[0].FromAccountId, b.id()) || string(in[0].Sealed) != "hello" {
		t.Fatalf("incoming %v", in)
	}
	accept := at("/v1/friend-requests/{}/accept", req.RequestId)
	hello := &cloudv1.AcceptFriendRequest{Sealed: []byte("hello back")}
	chainOf := func(p *person) string { return at("/v1/friends/{}/chain", p.id()) }

	// Only the one asked can accept, and until then neither reads the
	// other's chain.
	want(t, b.call("POST", accept, hello, nil), 404, apierr.NotFound)
	want(t, c.call("POST", accept, hello, nil), 404, apierr.NotFound)
	want(t, b.call("GET", chainOf(a), nil, nil), 404, apierr.NotFound)
	want(t, a.call("POST", accept, &cloudv1.AcceptFriendRequest{}, nil), 400, apierr.Malformed)
	want(t, a.call("POST", accept, hello, nil), 204, "")
	want(t, a.call("POST", accept, hello, nil), 204, "")

	fs := b.friends().Friends
	if len(fs) != 1 || !bytes.Equal(fs[0].AccountId, a.id()) || fs[0].Username != "anna" || string(fs[0].SealedHello) != "hello back" {
		t.Fatalf("friends %v", fs)
	}
	var links cloudv1.GetChainResponse
	want(t, b.call("GET", chainOf(a), nil, &links), 200, "")
	if len(links.Links) != 1 {
		t.Fatalf("chain %v", &links)
	}
	want(t, b.call("GET", chainOf(a)+"?after=x", nil, nil), 400, apierr.Malformed)
	want(t, c.call("GET", chainOf(a), nil, nil), 404, apierr.NotFound)
	want(t, b.call("POST", "/v1/friend-requests", byName(a, "anna"), nil), 409, apierr.AlreadyFriends)
	want(t, c.call("PUT", at("/v1/friends/{}/hello", a.id()), &cloudv1.PutHelloRequest{Sealed: []byte("x")}, nil), 404, apierr.NotFound)

	// Blocking ends it, and what the blocked one then tries tells nothing.
	want(t, a.call("DELETE", at("/v1/friends/{}", b.id())+"?block=yes", nil, nil), 400, apierr.Malformed)
	want(t, a.call("DELETE", at("/v1/friends/{}", b.id())+"?block=true", nil, nil), 204, "")
	want(t, b.call("GET", chainOf(a), nil, nil), 404, apierr.NotFound)
	want(t, b.call("POST", "/v1/usernames/lookup", &cloudv1.LookupUsernameRequest{Username: "anna"}, nil), 404, apierr.NotFound)
	want(t, b.call("POST", "/v1/friend-requests", byName(a, "anna"), nil), 200, "")
	f := a.friends()
	if len(f.Incoming) != 0 || len(f.Friends) != 0 || len(f.BlockedAccountIds) != 1 || !bytes.Equal(f.BlockedAccountIds[0], b.id()) {
		t.Fatalf("after blocking %v", f)
	}
	if out := b.friends().Outgoing; len(out) != 1 {
		t.Fatalf("a blocked request does not look sent: %v", out)
	}
	want(t, a.call("DELETE", at("/v1/blocks/{}", b.id()), nil, nil), 204, "")
	if got := a.friends().BlockedAccountIds; len(got) != 0 {
		t.Fatalf("blocked %v", got)
	}
}

func TestInvites(t *testing.T) {
	e := newEnv(t, noLimits)
	a, b := e.person("inv/a"), e.person("inv/b")
	secret := sha256Sum([]byte("secret"))
	good := func() *cloudv1.CreateInviteRequest {
		return &cloudv1.CreateInviteRequest{InviteId: ids.New().Bytes(), SecretHash: sha256Sum(secret)}
	}
	for name, edit := range map[string]func(*cloudv1.CreateInviteRequest){
		"no id":        func(r *cloudv1.CreateInviteRequest) { r.InviteId = nil },
		"short hash":   func(r *cloudv1.CreateInviteRequest) { r.SecretHash = r.SecretHash[:16] },
		"past 30 days": func(r *cloudv1.CreateInviteRequest) { r.ValidMs = maxInviteLife.Milliseconds() + 1 },
		"negative":     func(r *cloudv1.CreateInviteRequest) { r.ValidMs = -1 },
		"21 uses":      func(r *cloudv1.CreateInviteRequest) { r.Uses = 21 },
	} {
		r := good()
		edit(r)
		if got := a.call("POST", "/v1/invites", r, nil); got.errCode() != apierr.Malformed {
			t.Errorf("invite with %s: %d %s", name, got.code, got.body)
		}
	}
	inv := good()
	want(t, a.call("POST", "/v1/invites", inv, nil), 204, "")
	path := at("/v1/invites/{}", inv.InviteId)
	var card cloudv1.CardResponse
	want(t, b.call("GET", path, nil, &card), 200, "")
	if !bytes.Contains(card.Card.GetCard(), a.id()) {
		t.Fatal("not the inviter's card")
	}
	listed := a.friends().Invites
	if len(listed) != 1 || listed[0].UsesLeft != 1 || listed[0].ExpiresMs-listed[0].CreatedMs != inviteLife.Milliseconds() {
		t.Fatalf("invites %v", listed)
	}
	ask := func(secret []byte) *cloudv1.FriendRequest {
		return &cloudv1.FriendRequest{RequestId: ids.New().Bytes(), ToAccountId: a.id(), Sealed: []byte("hello"),
			By: &cloudv1.FriendRequest_Invite{Invite: &cloudv1.InviteProof{InviteId: inv.InviteId, Secret: secret}}}
	}
	want(t, b.call("POST", "/v1/friend-requests", ask(sha256Sum([]byte("guess"))), nil), 404, apierr.NotFound)
	want(t, b.call("POST", "/v1/friend-requests", ask([]byte("short")), nil), 400, apierr.Malformed)

	// A stranger's withdrawal does nothing; the inviter's does.
	want(t, b.call("DELETE", path, nil, nil), 204, "")
	want(t, b.call("GET", path, nil, nil), 200, "")
	want(t, a.call("DELETE", path, nil, nil), 204, "")
	want(t, b.call("GET", path, nil, nil), 404, apierr.NotFound)
	want(t, b.call("POST", "/v1/friend-requests", ask(secret), nil), 404, apierr.NotFound)

	for range 20 {
		want(t, a.call("POST", "/v1/invites", good(), nil), 204, "")
	}
	r := a.call("POST", "/v1/invites", good(), nil)
	want(t, r, 403, apierr.LimitReached)
	if !strings.Contains(string(r.body), `"limit":"invites"`) {
		t.Fatalf("limit %s", r.body)
	}
}

func TestLetters(t *testing.T) {
	e := newEnv(t, noLimits)
	a, b, c := e.person("letter/a"), e.person("letter/b"), e.person("letter/c")
	befriend(a, b)
	letter := func(to *person, devices ...*chaintest.Device) *cloudv1.SendLetterRequest {
		r := &cloudv1.SendLetterRequest{LetterId: ids.New().Bytes(), ToAccountId: to.id()}
		for _, d := range devices {
			r.Copies = append(r.Copies, &cloudv1.LetterCopy{ToDeviceId: d.ID.Bytes(), Sealed: []byte("for " + d.ID.String())})
		}
		return r
	}
	want(t, a.call("POST", "/v1/letters", letter(b), nil), 400, apierr.Malformed)
	want(t, a.call("POST", "/v1/letters", letter(b, b.dev, b.dev), nil), 400, apierr.Malformed)
	want(t, a.call("POST", "/v1/letters", letter(b, a.dev), nil), 400, apierr.Malformed)
	want(t, a.call("POST", "/v1/letters", letter(b, c.dev), nil), 404, apierr.NotFound)
	want(t, c.call("POST", "/v1/letters", letter(b, b.dev), nil), 404, apierr.NotFound)

	l := letter(b, b.dev)
	want(t, a.call("POST", "/v1/letters", l, nil), 204, "")
	want(t, a.call("POST", "/v1/letters", l, nil), 204, "")
	got := b.mail()
	if len(got) != 1 || got[0].Kind != cloudv1.MailKind_MAIL_KIND_LETTER || !bytes.Equal(got[0].LetterId, l.LetterId) ||
		!bytes.Equal(got[0].FromAccountId, a.id()) || !bytes.Equal(got[0].FromDeviceId, a.dev.ID.Bytes()) || !bytes.Equal(got[0].Body, l.Copies[0].Sealed) {
		t.Fatalf("mail %v", got)
	}
	want(t, b.call("GET", "/v1/mail?after=-1", nil, nil), 400, apierr.Malformed)
	want(t, b.call("GET", "/v1/mail?before=1", nil, nil), 400, apierr.Malformed)
	want(t, b.call("POST", "/v1/mail/ack", &cloudv1.AckMailRequest{N: got[0].N}, nil), 204, "")
	if left := b.mail(); len(left) != 0 {
		t.Fatalf("after ack %v", left)
	}

	// The most a letter can hold fits in one request.
	big := &cloudv1.SendLetterRequest{LetterId: ids.New().Bytes(), ToAccountId: b.id()}
	for range maxLetterCopies {
		big.Copies = append(big.Copies, &cloudv1.LetterCopy{ToDeviceId: ids.New().Bytes(), Sealed: make([]byte, maxSealed)})
	}
	want(t, a.call("POST", "/v1/letters", big, nil), 404, apierr.NotFound)
}

func TestGroups(t *testing.T) {
	e := newEnv(t, noLimits)
	a, b, c := e.person("group/a"), e.person("group/b"), e.person("group/c")
	befriend(a, b)
	id := ids.New().Bytes()
	path := at("/v1/mls/groups/{}", id)
	create := &cloudv1.CreateGroupRequest{GroupId: id, Kind: cloudv1.GroupKind_GROUP_KIND_ROOM}

	want(t, a.call("POST", "/v1/mls/groups", &cloudv1.CreateGroupRequest{GroupId: id, Kind: 4}, nil), 400, apierr.Malformed)
	want(t, a.call("POST", "/v1/mls/groups", create, nil), 204, "")
	want(t, a.call("POST", "/v1/mls/groups", create, nil), 204, "")
	want(t, b.call("POST", "/v1/mls/groups", create, nil), 400, apierr.Malformed) // the id is taken

	want(t, b.call("POST", "/v1/mls/key-packages", &cloudv1.PutKeyPackagesRequest{OneTime: [][]byte{[]byte("kp1")}, LastResort: []byte("last")}, nil), 204, "")
	want(t, b.call("POST", "/v1/mls/key-packages", &cloudv1.PutKeyPackagesRequest{OneTime: [][]byte{make([]byte, maxKeyPackage+1)}}, nil), 400, apierr.Malformed)
	if f := b.friends(); f.KeyPackages != 1 || !f.LastResort {
		t.Fatalf("key packages %d %v", f.KeyPackages, f.LastResort)
	}
	claim := &cloudv1.ClaimKeyPackagesRequest{AccountId: b.id()}
	want(t, c.call("POST", "/v1/mls/key-packages/claim", claim, nil), 404, apierr.NotFound)
	for _, kp := range []string{"kp1", "last", "last"} {
		var got cloudv1.ClaimKeyPackagesResponse
		want(t, a.call("POST", "/v1/mls/key-packages/claim", claim, &got), 200, "")
		if len(got.Packages) != 1 || string(got.Packages[0].KeyPackage) != kp || !bytes.Equal(got.Packages[0].DeviceId, b.dev.ID.Bytes()) {
			t.Fatalf("claimed %v, want %s", &got, kp)
		}
	}

	bDev := [][]byte{b.dev.ID.Bytes()}
	add := &cloudv1.CommitRequest{Commit: []byte("commit"), AddedDeviceIds: bDev, Welcome: []byte("welcome")}
	for name, bad := range map[string]*cloudv1.CommitRequest{
		"no commit":           {},
		"no welcome":          {Commit: []byte("c"), AddedDeviceIds: bDev},
		"welcome for nobody":  {Commit: []byte("c"), Welcome: []byte("w")},
		"one device twice":    {Commit: []byte("c"), AddedDeviceIds: [][]byte{bDev[0], bDev[0]}, Welcome: []byte("w")},
		"itself removed":      {Commit: []byte("c"), RemovedDeviceIds: [][]byte{a.dev.ID.Bytes()}},
		"an oversized commit": {Commit: make([]byte, maxCommit+1)},
	} {
		if r := a.call("POST", path+"/commit", bad, nil); r.errCode() != apierr.Malformed {
			t.Errorf("commit with %s: %d %s", name, r.code, r.body)
		}
	}
	stranger := &cloudv1.CommitRequest{Commit: []byte("c"), AddedDeviceIds: [][]byte{c.dev.ID.Bytes()}, Welcome: []byte("w")}
	want(t, a.call("POST", path+"/commit", stranger, nil), 400, apierr.Malformed)
	want(t, a.call("POST", at("/v1/mls/groups/{}/commit", ids.New().Bytes()), stranger, nil), 404, apierr.NotFound)
	want(t, a.call("POST", path+"/commit", add, nil), 204, "")
	want(t, a.call("POST", path+"/commit", add, nil), 204, "")
	want(t, a.call("POST", path+"/commit", &cloudv1.CommitRequest{Commit: []byte("late")}, nil), 409, apierr.EpochConflict)
	want(t, b.call("POST", path+"/commit", &cloudv1.CommitRequest{Epoch: 1, Commit: []byte("c")}, nil), 403, apierr.NotAMember)
	want(t, c.call("POST", path+"/commit", &cloudv1.CommitRequest{Epoch: 1, Commit: []byte("c")}, nil), 403, apierr.NotAMember)

	m := b.mail()
	if len(m) != 1 || m[0].Kind != cloudv1.MailKind_MAIL_KIND_WELCOME || m[0].Epoch != 1 || string(m[0].Body) != "welcome" ||
		m[0].GroupKind != cloudv1.GroupKind_GROUP_KIND_ROOM || !bytes.Equal(m[0].GroupId, id) {
		t.Fatalf("mail %v", m)
	}
	if g := b.friends().Groups; len(g) != 1 || g[0].Epoch != 1 || len(g[0].MemberDeviceIds) != 2 || !bytes.Equal(g[0].OwnerAccountId, a.id()) {
		t.Fatalf("groups %v", g)
	}

	msg := &cloudv1.GroupMessageRequest{Epoch: 1, Message: []byte("song"), Slot: 1}
	want(t, a.call("POST", path+"/messages", &cloudv1.GroupMessageRequest{Epoch: 1, Message: []byte("x"), Slot: 16}, nil), 400, apierr.Malformed)
	want(t, a.call("POST", path+"/messages", &cloudv1.GroupMessageRequest{Epoch: 1}, nil), 400, apierr.Malformed)
	want(t, a.call("POST", path+"/messages", &cloudv1.GroupMessageRequest{Message: []byte("x")}, nil), 409, apierr.EpochConflict)
	want(t, c.call("POST", path+"/messages", msg, nil), 403, apierr.NotAMember)
	want(t, a.call("POST", path+"/messages", msg, nil), 204, "")

	// Handing over, leaving and ending.
	want(t, c.call("PUT", path+"/owner", &cloudv1.SetGroupOwnerRequest{AccountId: c.id()}, nil), 403, apierr.NotAMember)
	want(t, b.call("PUT", path+"/owner", &cloudv1.SetGroupOwnerRequest{AccountId: b.id()}, nil), 403, apierr.NotAMember)
	want(t, a.call("PUT", path+"/owner", &cloudv1.SetGroupOwnerRequest{AccountId: c.id()}, nil), 404, apierr.NotFound)
	want(t, a.call("PUT", path+"/owner", &cloudv1.SetGroupOwnerRequest{AccountId: b.id()}, nil), 204, "")
	want(t, a.call("DELETE", path, nil, nil), 403, apierr.NotAMember)
	want(t, a.call("DELETE", path+"/members/me", nil, nil), 204, "")
	want(t, b.call("DELETE", path, nil, nil), 204, "")
	want(t, b.call("DELETE", path, nil, nil), 204, "")
	want(t, b.call("POST", path+"/messages", msg, nil), 404, apierr.NotFound)
	if g := b.friends().Groups; len(g) != 0 {
		t.Fatalf("groups %v", g)
	}

	// The free plan has one open room.
	want(t, a.call("POST", "/v1/mls/groups", &cloudv1.CreateGroupRequest{GroupId: ids.New().Bytes(), Kind: 2}, nil), 204, "")
	r := a.call("POST", "/v1/mls/groups", &cloudv1.CreateGroupRequest{GroupId: ids.New().Bytes(), Kind: 2}, nil)
	want(t, r, 403, apierr.LimitReached)
	if !strings.Contains(string(r.body), `"limit":"open_rooms"`) {
		t.Fatalf("limit %s", r.body)
	}
}

// TestFriendsLive follows two friends' connections through the hints and an
// mls frame, with the store and the hub wired as the server wires them.
func TestFriendsLive(t *testing.T) {
	e, url := liveServer(t)
	a, b, c := e.person("flive/a"), e.person("flive/b"), e.person("flive/c")
	la, lb, lc := dialLive(t, url, a.tok), dialLive(t, url, b.tok), dialLive(t, url, c.tok)

	befriend(a, b) // the invite is a's own doing; the friendship is news
	la.expect(cloudv1.FrameType_FRAME_TYPE_FRIENDS_HINT, &cloudv1.FriendsHint{})

	id := ids.New().Bytes()
	path := at("/v1/mls/groups/{}", id)
	want(t, a.call("POST", "/v1/mls/groups", &cloudv1.CreateGroupRequest{GroupId: id, Kind: cloudv1.GroupKind_GROUP_KIND_ROOM}, nil), 204, "")
	want(t, a.call("POST", path+"/commit", &cloudv1.CommitRequest{Commit: []byte("commit"), AddedDeviceIds: [][]byte{b.dev.ID.Bytes()}, Welcome: []byte("w")}, nil), 204, "")
	lb.expect(cloudv1.FrameType_FRAME_TYPE_MAIL_HINT, &cloudv1.MailHint{})

	la.send(cloudv1.FrameType_FRAME_TYPE_MLS, &cloudv1.GroupFrame{GroupId: id, Message: []byte("state")})
	var got cloudv1.GroupFrame
	lb.expect(cloudv1.FrameType_FRAME_TYPE_MLS, &got)
	if !bytes.Equal(got.GroupId, id) || string(got.Message) != "state" || !bytes.Equal(got.FromDeviceId, a.dev.ID.Bytes()) {
		t.Fatalf("frame %v", &got)
	}
	var refused cloudv1.ErrorFrame
	lc.send(cloudv1.FrameType_FRAME_TYPE_MLS, &cloudv1.GroupFrame{GroupId: id, Message: []byte("intruder")})
	lc.expect(cloudv1.FrameType_FRAME_TYPE_ERROR, &refused)
	if refused.GetError().GetCode() != string(apierr.NotAMember) {
		t.Fatalf("refused with %v", &refused)
	}

	// Unfriending takes b out of the room before anything else is sent.
	want(t, a.call("DELETE", at("/v1/friends/{}", b.id()), nil, nil), 204, "")
	lb.expect(cloudv1.FrameType_FRAME_TYPE_MAIL_HINT, &cloudv1.MailHint{})
	lb.expect(cloudv1.FrameType_FRAME_TYPE_FRIENDS_HINT, &cloudv1.FriendsHint{})
	la.send(cloudv1.FrameType_FRAME_TYPE_MLS, &cloudv1.GroupFrame{GroupId: id, Message: []byte("after")})
	lb.send(cloudv1.FrameType_FRAME_TYPE_MLS, &cloudv1.GroupFrame{GroupId: id, Message: []byte("still here")})
	lb.expect(cloudv1.FrameType_FRAME_TYPE_ERROR, &refused)
	if refused.GetError().GetCode() != string(apierr.NotAMember) {
		t.Fatalf("refused with %v", &refused)
	}

	// A friend hears that an account's chain changed. The removed device is
	// told to go, and its session reads no mail.
	befriend(a, c)
	d := chaintest.NewDevice("flive/a2")
	want(t, a.call("POST", "/v1/chain", &cloudv1.AppendChainRequest{Link: a.acct.Add(d)}, nil), 200, "")
	tok, _ := e.login(a.acct, d)
	lc.expect(cloudv1.FrameType_FRAME_TYPE_FRIENDS_HINT, &cloudv1.FriendsHint{})
	ld := dialLive(t, url, tok)
	rm := a.acct.Remove(d)
	want(t, a.call("POST", "/v1/chain", &cloudv1.AppendChainRequest{Link: rm, WrappedRecoveryBundle: chaintest.Bundle(rm),
		KeyUpdates: chaintest.KeyUpdates(rm, []ids.ID{a.dev.ID})}, nil), 200, "")
	lc.expect(cloudv1.FrameType_FRAME_TYPE_FRIENDS_HINT, &cloudv1.FriendsHint{})
	ld.expectBye(live.ReasonDeviceRemoved)
	want(t, e.call("GET", "/v1/mail", tok, nil, nil), 401, apierr.SessionExpired)
}

// TestFriendsLimits checks that each of the new rate limits is applied.
func TestFriendsLimits(t *testing.T) {
	e := newEnv(t)
	a := e.person("limits/a")
	until := func(max int, method, path string, in proto.Message) {
		t.Helper()
		for i := range max + 1 {
			r := a.call(method, path, in, nil)
			if r.errCode() == apierr.RateLimited {
				if i != max || r.hdr.Get("Retry-After") == "" {
					t.Fatalf("%s limited after %d, want %d", path, i, max)
				}
				return
			}
		}
		t.Fatalf("%s is not limited", path)
	}
	until(20, "POST", "/v1/usernames/lookup", &cloudv1.LookupUsernameRequest{Username: "nobody_here"})
	until(10, "PUT", "/v1/username", &cloudv1.SetUsernameRequest{Username: "admin"})
	until(20, "POST", "/v1/friend-requests", nil)
	until(10, "GET", "/v1/invites/"+ids.New().String(), nil)
	// The device's own limit comes before a letter's burst of 250 ends.
}

func TestFriendsNothingSecretInLogs(t *testing.T) {
	e := newEnv(t, noLimits)
	a, b := e.person("flog/a"), e.person("flog/b")
	want(t, a.call("PUT", "/v1/username", &cloudv1.SetUsernameRequest{Username: "secretname"}, nil), 204, "")
	want(t, b.call("PUT", "/v1/username", &cloudv1.SetUsernameRequest{Username: "secretname"}, nil), 409, apierr.UsernameTaken)
	secret := sha256.Sum256([]byte("the secret"))
	want(t, b.call("POST", "/v1/friend-requests", &cloudv1.FriendRequest{RequestId: ids.New().Bytes(), ToAccountId: a.id(), Sealed: []byte("sealedbody"),
		By: &cloudv1.FriendRequest_Invite{Invite: &cloudv1.InviteProof{InviteId: ids.New().Bytes(), Secret: secret[:]}}}, nil), 404, apierr.NotFound)
	invite := ids.New()
	want(t, b.call("GET", "/v1/invites/"+invite.String(), nil, nil), 404, apierr.NotFound)
	want(t, b.call("DELETE", at("/v1/friends/{}", a.id()), nil, nil), 204, "")
	logs := e.log.String()
	for _, s := range []string{"secretname", hex.EncodeToString(secret[:]), "sealedbody", invite.String(), a.acct.ID.String(), b.dev.ID.String()} {
		if strings.Contains(logs, s) {
			t.Fatalf("%q is in the log", s)
		}
	}
}
