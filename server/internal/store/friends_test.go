package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/Ivorisnoob/koda-cloud/server/internal/chain/chaintest"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
)

// person is an account with a device that has a session and a username.
type person struct {
	t    *testing.T
	db   *DB
	acct *chaintest.Account
	dev  *chaintest.Device
	tok  []byte
	name string
}

func newPerson(t *testing.T, db *DB, label string) *person {
	t.Helper()
	acct, dev := newAccount(t, db, label)
	tok, err := session(t, db, acct, dev)
	if err != nil {
		t.Fatal(err)
	}
	p := &person{t: t, db: db, acct: acct, dev: dev, tok: tok, name: freshName()}
	card := Card{Card: []byte("card"), Signature: make([]byte, 64)}
	if err := db.PutCard(context.Background(), p.at(2000), card, func(aik, genesis []byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := db.SetUsername(context.Background(), p.at(2000), p.name); err != nil {
		t.Fatal(err)
	}
	return p
}

// freshName is a name no other run used: the PostgreSQL suite shares its
// database.
func freshName() string { return "u" + ids.New().String()[:15] }

func (p *person) id() ids.ID { return p.acct.ID }

// at is the person's device acting at a time, before its session ends.
func (p *person) at(ms int64) Actor {
	return Actor{Account: p.acct.ID, Device: p.dev.ID, SessionHash: p.tok, NowMs: ms}
}

// later is the same with a session made then.
func (p *person) later(ms int64) Actor {
	p.t.Helper()
	h := sha256.Sum256(ids.New().Bytes())
	err := p.db.b.q().insertSession(context.Background(), h[:], p.acct.ID[:], p.dev.ID[:], ms, ms+1000)
	if err != nil {
		p.t.Fatal(err)
	}
	return Actor{Account: p.acct.ID, Device: p.dev.ID, SessionHash: h[:], NowMs: ms}
}

// link adds a second device to the account and returns it as its own person.
func (p *person) link(label string) *person {
	p.t.Helper()
	dev := chaintest.NewDevice(p.t.Name() + "/" + label + "/" + ids.New().String())
	if err := appendLink(p.t, p.db, p.acct, p.dev, p.acct.Add(dev)); err != nil {
		p.t.Fatal(err)
	}
	tok, err := session(p.t, p.db, p.acct, dev)
	if err != nil {
		p.t.Fatal(err)
	}
	return &person{t: p.t, db: p.db, acct: p.acct, dev: dev, tok: tok, name: p.name}
}

func ten(string) int { return 10 }

func byName(to *person, id ids.ID, sealed string) NewFriendRequest {
	return NewFriendRequest{ID: id, To: to.id(), Sealed: []byte(sealed), Username: to.name}
}

func (p *person) friends(ms int64) Friends {
	p.t.Helper()
	f, err := p.db.Friends(context.Background(), p.id(), ms)
	if err != nil {
		p.t.Fatal(err)
	}
	return f
}

func befriend(t *testing.T, a, b *person) {
	t.Helper()
	ctx := context.Background()
	if ok, err := a.db.RequestFriend(ctx, a.at(2000), byName(b, ids.New(), "hello from a"), ten); err != nil || ok {
		t.Fatalf("ask: %v %v", ok, err)
	}
	if ok, err := a.db.RequestFriend(ctx, b.at(2000), byName(a, ids.New(), "hello from b"), ten); err != nil || !ok {
		t.Fatalf("cross: %v %v", ok, err)
	}
}

func mailOf(t *testing.T, db *DB, dev ids.ID) []Mail {
	t.Helper()
	m, _, err := db.Mail(context.Background(), dev, 0)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func kinds(mail []Mail) []MailKind {
	out := []MailKind{}
	for _, m := range mail {
		out = append(out, m.Kind)
	}
	return out
}

// Two requests that cross make one friendship, whichever comes first, and
// repeating either changes nothing.
func TestCrossingRequests(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		for range 5 {
			a, b := newPerson(t, db, "a"), newPerson(t, db, "b")
			ra, rb := byName(b, ids.New(), "from a"), byName(a, ids.New(), "from b")
			var wg sync.WaitGroup
			var made [2]bool
			var errs [2]error
			wg.Go(func() { made[0], errs[0] = db.RequestFriend(ctx, a.at(2000), ra, ten) })
			wg.Go(func() { made[1], errs[1] = db.RequestFriend(ctx, b.at(2000), rb, ten) })
			wg.Wait()
			if errs[0] != nil || errs[1] != nil || made[0] == made[1] {
				t.Fatalf("made %v, errors %v", made, errs)
			}
			fa, fb := a.friends(2000), b.friends(2000)
			if len(fa.Friends) != 1 || len(fb.Friends) != 1 || string(fa.Friends[0].Hello) != "from b" || string(fb.Friends[0].Hello) != "from a" {
				t.Fatalf("friends: %+v / %+v", fa.Friends, fb.Friends)
			}
			if len(fa.Outgoing)+len(fa.Incoming)+len(fb.Outgoing)+len(fb.Incoming) != 0 {
				t.Fatal("requests left over")
			}
			for _, r := range []struct {
				by  *person
				req NewFriendRequest
			}{{a, ra}, {b, rb}} {
				if ok, err := db.RequestFriend(ctx, r.by.at(2000), r.req, ten); err != nil || !ok {
					t.Fatalf("retry: %v %v", ok, err)
				}
				r.req.ID = ids.New()
				if _, err := db.RequestFriend(ctx, r.by.at(2000), r.req, ten); !errors.Is(err, ErrAlreadyFriends) {
					t.Fatalf("asking a friend: %v", err)
				}
			}
		}
	})
}

// A declined asker sees what one still waiting sees: the request as sent,
// whatever they do, until it runs out. The one who declined is not asked
// again in that time.
func TestDeclineIsSilent(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		a, b := newPerson(t, db, "asker"), newPerson(t, db, "asked")
		ask := func(by Actor, id ids.ID) {
			t.Helper()
			if ok, err := db.RequestFriend(ctx, by, byName(b, id, "x"), ten); err != nil || ok {
				t.Fatalf("ask: %v %v", ok, err)
			}
		}
		first := ids.New()
		ask(a.at(2000), first)
		if in := b.friends(2000).Incoming; len(in) != 1 || in[0].ID != first || in[0].FromUsername != a.name {
			t.Fatalf("incoming: %+v", in)
		}
		stranger := newPerson(t, db, "stranger")
		if err := db.AcceptFriend(ctx, stranger.at(2000), first, []byte("x"), ten); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a stranger accepted: %v", err)
		}
		if err := db.DropFriendRequest(ctx, stranger.at(2000), first); err != nil || len(b.friends(2000).Incoming) != 1 {
			t.Fatalf("a stranger dropped it: %v", err)
		}
		if err := db.DropFriendRequest(ctx, b.at(3000), first); err != nil {
			t.Fatal(err)
		}
		if err := db.AcceptFriend(ctx, b.at(3000), first, []byte("x"), ten); !errors.Is(err, ErrNotFound) {
			t.Fatalf("accepting what was declined: %v", err)
		}
		outgoing := func(ms int64, want ids.ID) {
			t.Helper()
			if out := a.friends(ms).Outgoing; len(out) != 1 || out[0].ID != want || out[0].ToUsername != b.name {
				t.Fatalf("outgoing: %+v", out)
			}
			if in := b.friends(ms).Incoming; len(in) != 0 {
				t.Fatalf("the one who declined was asked again: %+v", in)
			}
		}
		outgoing(3000, first)
		ask(a.at(3000), ids.New())
		outgoing(3000, first)
		// Withdrawing looks the same too, and does not reopen it.
		if err := db.DropFriendRequest(ctx, a.at(3000), first); err != nil {
			t.Fatal(err)
		}
		if out := a.friends(3000).Outgoing; len(out) != 0 {
			t.Fatalf("withdrawn, but still listed: %+v", out)
		}
		second := ids.New()
		ask(a.at(3000), second)
		outgoing(3000, second)
		// A janitor's run keeps the decline as long as it holds.
		if _, err := db.CleanFriends(ctx, RequestLifeMs); err != nil {
			t.Fatal(err)
		}
		outgoing(RequestLifeMs, second)
		// Thirty days on, both have run out and asking is new again.
		late := int64(3001 + RequestLifeMs)
		if _, err := db.CleanFriends(ctx, late); err != nil {
			t.Fatal(err)
		}
		third := ids.New()
		ask(a.later(late), third)
		if in := b.friends(late).Incoming; len(in) != 1 || in[0].ID != third {
			t.Fatalf("incoming after the decline ran out: %+v", in)
		}
		if err := db.AcceptFriend(ctx, b.later(late), third, []byte("hi"), ten); err != nil {
			t.Fatal(err)
		}
		if err := db.AcceptFriend(ctx, b.later(late), third, []byte("hi"), ten); err != nil {
			t.Fatalf("accepting twice: %v", err)
		}
		if f := a.friends(late).Friends; len(f) != 1 || string(f[0].Hello) != "hi" {
			t.Fatalf("friends: %+v", f)
		}
	})
}

// A blocked account finds no one by name or invite, and a request it sends
// anyway looks sent and is never seen.
func TestBlockedAccount(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		a, b := newPerson(t, db, "blocked"), newPerson(t, db, "blocker")
		befriend(t, a, b)
		inv := NewInvite{ID: ids.New(), SecretHash: make([]byte, 32), ExpiresMs: 9000, Uses: 5}
		if err := db.CreateInvite(ctx, b.at(2000), inv); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := db.Unfriend(ctx, b.at(2000), a.id(), true); err != nil {
				t.Fatal(err)
			}
		}
		if f := b.friends(2000); len(f.Friends) != 0 || !slices.Equal(f.Blocked, []ids.ID{a.id()}) {
			t.Fatalf("after blocking: %+v", f)
		}
		if _, err := db.AccountByUsername(ctx, a.id(), b.name); !errors.Is(err, ErrNotFound) {
			t.Fatalf("lookup: %v", err)
		}
		if _, err := db.Inviter(ctx, a.id(), inv.ID, 2000); !errors.Is(err, ErrNotFound) {
			t.Fatalf("invite: %v", err)
		}
		byInvite := NewFriendRequest{ID: ids.New(), To: b.id(), Sealed: []byte("x"), Invite: &InviteProof{ID: inv.ID, SecretHash: inv.SecretHash}}
		if _, err := db.RequestFriend(ctx, a.at(2000), byInvite, ten); !errors.Is(err, ErrNotFound) {
			t.Fatalf("request by invite: %v", err)
		}
		if ok, err := db.RequestFriend(ctx, a.at(2000), byName(b, ids.New(), "x"), ten); err != nil || ok {
			t.Fatalf("request by name: %v %v", ok, err)
		}
		if out, in := a.friends(2000).Outgoing, b.friends(2000).Incoming; len(out) != 1 || len(in) != 0 {
			t.Fatalf("outgoing %d, incoming %d", len(out), len(in))
		}
		// The blocker cannot ask either, until it unblocks.
		if _, err := db.RequestFriend(ctx, b.at(2000), byName(a, ids.New(), "x"), ten); !errors.Is(err, ErrNotFound) {
			t.Fatalf("the blocker asked: %v", err)
		}
		if err := db.Unblock(ctx, b.at(2000), a.id()); err != nil {
			t.Fatal(err)
		}
		if len(b.friends(2000).Incoming) != 0 {
			t.Fatal("unblocking showed the request made while blocked")
		}
	})
}

// The last use of an invite goes to one account however many ask at once.
func TestInviteUses(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		host := newPerson(t, db, "host")
		secret := sha256.Sum256(ids.New().Bytes())
		inv := NewInvite{ID: ids.New(), SecretHash: secret[:], ExpiresMs: 9000, Uses: 2}
		for range 2 {
			if err := db.CreateInvite(ctx, host.at(2000), inv); err != nil {
				t.Fatal(err)
			}
		}
		req := func(hash []byte) NewFriendRequest {
			return NewFriendRequest{ID: ids.New(), To: host.id(), Sealed: []byte("x"), Invite: &InviteProof{ID: inv.ID, SecretHash: hash}}
		}
		guests := make([]*person, 5)
		for i := range guests {
			guests[i] = newPerson(t, db, "guest")
		}
		if _, err := db.RequestFriend(ctx, guests[0].at(2000), req(make([]byte, 32)), ten); !errors.Is(err, ErrNotFound) {
			t.Fatalf("wrong secret: %v", err)
		}
		if _, err := db.RequestFriend(ctx, guests[0].later(9000), req(inv.SecretHash), ten); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expired: %v", err)
		}
		if err := db.DeleteInvite(ctx, guests[0].at(2000), inv.ID); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		reqs, errs := make([]NewFriendRequest, len(guests)), make([]error, len(guests))
		for i, g := range guests {
			reqs[i] = req(inv.SecretHash)
			wg.Go(func() { _, errs[i] = db.RequestFriend(ctx, g.at(2000), reqs[i], ten) })
		}
		wg.Wait()
		made := 0
		for i, err := range errs {
			switch {
			case err == nil:
				made++
				// The invite is used up; the retry still succeeds.
				if ok, err := db.RequestFriend(ctx, guests[i].at(2000), reqs[i], ten); err != nil || !ok {
					t.Fatalf("retry: %v %v", ok, err)
				}
			case !errors.Is(err, ErrNotFound):
				t.Fatal(err)
			}
		}
		if f := host.friends(2000); made != 2 || len(f.Friends) != 2 || len(f.Invites) != 0 {
			t.Fatalf("%d made friends, host has %d and %d invites", made, len(f.Friends), len(f.Invites))
		}
	})
}

// A name goes to one account, stays held for the one that gave it up, and
// stays held for no one when its account is deleted.
func TestUsernameHolds(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		a, b := newPerson(t, db, "a"), newPerson(t, db, "b")
		old, name := a.name, freshName()
		if err := db.SetUsername(ctx, b.at(2000), old); !errors.Is(err, ErrUsernameTaken) {
			t.Fatalf("taking a name in use: %v", err)
		}
		for range 2 {
			if err := db.SetUsername(ctx, a.at(2000), name); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := db.AccountByUsername(ctx, b.id(), old); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a held name still finds its account: %v", err)
		}
		if err := db.SetUsername(ctx, b.at(3000), old); !errors.Is(err, ErrUsernameTaken) {
			t.Fatalf("taking a held name: %v", err)
		}
		if err := db.SetUsername(ctx, a.at(3000), old); err != nil {
			t.Fatalf("taking one's own name back: %v", err)
		}
		if err := db.DeleteAccount(ctx, a.id(), a.dev.ID, a.tok, 2500, challenge(2500)); err != nil {
			t.Fatal(err)
		}
		if err := db.SetUsername(ctx, b.at(3000), old); !errors.Is(err, ErrUsernameTaken) {
			t.Fatalf("taking a deleted account's name: %v", err)
		}
		// Races for one free name have one winner.
		free := int64(2500 + UsernameHoldMs)
		rivals := []*person{b, newPerson(t, db, "c"), newPerson(t, db, "d")}
		errs := make([]error, len(rivals))
		var wg sync.WaitGroup
		for i, p := range rivals {
			by := p.later(free)
			wg.Go(func() { errs[i] = db.SetUsername(ctx, by, old) })
		}
		wg.Wait()
		won := 0
		for _, err := range errs {
			if err == nil {
				won++
			} else if !errors.Is(err, ErrUsernameTaken) {
				t.Fatal(err)
			}
		}
		if won != 1 {
			t.Fatalf("%d accounts took one name: %v", won, errs)
		}
	})
}

// A card counts only while the key that signed it is in force, and carries
// the removals that led to it.
func TestCardAfterRemoval(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		a := newPerson(t, db, "a")
		second := a.link("second")
		if _, links, err := db.Card(ctx, a.id()); err != nil || len(links) != 0 {
			t.Fatalf("card: %v, %d hand-overs", err, len(links))
		}
		if err := appendLink(t, db, a.acct, a.dev, a.acct.Remove(second.dev)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := db.Card(ctx, a.id()); !errors.Is(err, ErrNotFound) || a.friends(2000).HasCard {
			t.Fatalf("the old card outlived its key: %v", err)
		}
		if err := db.SetUsername(ctx, a.at(2000), freshName()); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a username without a card: %v", err)
		}
		card := Card{Card: []byte("card"), Signature: make([]byte, 64)}
		if err := db.PutCard(ctx, a.at(2000), card, func(aik, genesis []byte) error {
			if string(aik) != string(a.acct.AIKPublic()) || string(genesis) == string(aik) {
				t.Errorf("checked against %x and %x", aik, genesis)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, links, err := db.Card(ctx, a.id()); err != nil || len(links) != 1 || links[0].Seq != 2 {
			t.Fatalf("card: %v, hand-overs %+v", err, links)
		}
	})
}

// Either side's friends limit refuses a friendship.
func TestFriendLimits(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		one := func(string) int { return 1 }
		a, b, c := newPerson(t, db, "a"), newPerson(t, db, "b"), newPerson(t, db, "c")
		waiting := ids.New()
		if _, err := db.RequestFriend(ctx, c.at(2000), byName(a, waiting, "x"), one); err != nil {
			t.Fatal(err)
		}
		befriend(t, a, b)
		var le *LimitError
		if _, err := db.RequestFriend(ctx, a.at(2000), byName(c, ids.New(), "x"), one); !errors.As(err, &le) || le.Limit != LimitFriends {
			t.Fatalf("a full account asked: %v", err)
		}
		if _, err := db.RequestFriend(ctx, c.at(2000), byName(b, ids.New(), "x"), one); !errors.As(err, &le) || le.Limit != LimitFriends {
			t.Fatalf("a full account was asked: %v", err)
		}
		if err := db.AcceptFriend(ctx, a.at(2000), waiting, []byte("x"), one); !errors.As(err, &le) || le.Limit != LimitFriends {
			t.Fatalf("a full account accepted: %v", err)
		}
		if err := db.AcceptFriend(ctx, a.at(2000), waiting, []byte("x"), ten); err != nil {
			t.Fatal(err)
		}
	})
}

// Everything two accounts do to each other at once settles without a
// deadlock or a half-made friendship.
func TestFriendsUnderContention(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		people := make([]*person, 4)
		for i := range people {
			people[i] = newPerson(t, db, "p")
		}
		limits := func(string) GroupLimits { return GroupLimits{RoomSize: 10, OpenRooms: 100, SharedPlaylists: 100} }
		var wg sync.WaitGroup
		for i, me := range people {
			wg.Go(func() {
				for round := range 6 {
					other := people[(i+1+round%3)%4]
					group := ids.New()
					_, reqErr := db.RequestFriend(ctx, me.at(2000), byName(other, ids.New(), "x"), ten)
					for _, err := range []error{
						reqErr,
						db.SendLetter(ctx, me.at(2000), ids.New(), other.id(), []LetterCopy{{other.dev.ID, []byte("l")}}),
						db.CreateGroup(ctx, me.at(2000), group, GroupPlaylist, limits),
						db.CommitGroup(ctx, me.at(2000), Commit{Group: group, Commit: []byte("c"), Welcome: []byte("w"), Added: []ids.ID{other.dev.ID}}, limits),
						db.AckMail(ctx, me.dev.ID, 3),
						db.Unfriend(ctx, me.at(2000), other.id(), false),
					} {
						if err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrCannotAdd) && !errors.Is(err, ErrAlreadyFriends) {
							t.Error(err)
						}
					}
				}
			})
		}
		wg.Wait()
		for _, a := range people {
			for _, f := range a.friends(2000).Friends {
				if ok, err := db.MayReadChain(ctx, f.Account, a.id()); err != nil || !ok {
					t.Errorf("one-sided friendship: %v", err)
				}
			}
		}
	})
}
