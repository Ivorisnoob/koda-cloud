// Cards, usernames, invites, friend requests, friendships and blocks
// (spec/v1/friends.md). Everything that joins or parts two accounts runs
// under both accounts' locks (change.go).

package store

import (
	"context"
	"crypto/subtle"
	"errors"

	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
)

// Bounds and lives of spec/v1/friends.md.
const (
	UsernameHoldMs  = 30 * dayMs
	RequestLifeMs   = 30 * dayMs
	MaxOpenInvites  = 20
	MaxSentRequests = 50
	MaxBlocks       = 5000
	// MaxHandovers bounds the hand-overs a card is answered with. An
	// account that removed more devices than this has no readable card.
	MaxHandovers = 2000
	// The newest incoming requests are listed, and of what is sealed in
	// them, and in friends' hellos, at most this much of each.
	maxIncoming    = 100
	maxSealedBytes = 4 << 20
	sealedPage     = 20
)

// Names of limits the store refuses with.
const (
	LimitInvites        = "invites"
	LimitFriendRequests = "friend_requests"
	LimitFriends        = "friends"
	LimitBlocks         = "blocks"
)

// Card is an account's card as received.
type Card struct {
	Card      []byte
	Signature []byte
}

// HandoverLink is a stored removal link.
type HandoverLink struct {
	Seq     uint64
	Payload []byte
}

// NewInvite is an invite to store.
type NewInvite struct {
	ID         ids.ID
	SecretHash []byte
	ExpiresMs  int64
	Uses       int
}

// Invite is an open invite.
type Invite struct {
	ID        ids.ID
	Inviter   ids.ID
	CreatedMs int64
	ExpiresMs int64
	UsesLeft  int
}

// NewFriendRequest is a request to become friends. Exactly one of Invite
// and Username says how the account was reached.
type NewFriendRequest struct {
	ID       ids.ID
	To       ids.ID
	Sealed   []byte
	Invite   *InviteProof
	Username string
}

// InviteProof is an invite and the SHA-256 of the secret presented for it.
type InviteProof struct {
	ID         ids.ID
	SecretHash []byte
}

// Friend is one friend, as an account sees it.
type Friend struct {
	Account  ids.ID
	SinceMs  int64
	Username string
	HeadSeq  uint64
	Hello    []byte
}

// IncomingRequest is a request waiting for an account's answer.
type IncomingRequest struct {
	ID           ids.ID
	From         ids.ID
	FromUsername string
	Sealed       []byte
	CreatedMs    int64
}

// OutgoingRequest is a request an account sent, as it sees it.
type OutgoingRequest struct {
	ID         ids.ID
	To         ids.ID
	ToUsername string
	CreatedMs  int64
}

// Friends is everything about an account's friends.
type Friends struct {
	Username string
	HasCard  bool
	Friends  []Friend
	Incoming []IncomingRequest
	Outgoing []OutgoingRequest
	Blocked  []ids.ID
	Invites  []Invite
}

type cardRow struct {
	Card      []byte
	Signature []byte
	AikPublic []byte
}

type handoverRow struct {
	Seq           int64
	SignedPayload []byte
}

type usernameRow struct {
	AccountID   []byte
	HeldUntilMs *int64
}

type inviteRow struct {
	ID               []byte
	InviterAccountID []byte
	SecretHash       []byte
	CreatedMs        int64
	ExpiresMs        int64
	UsesLeft         int64
}

type requestRow struct {
	ID            []byte
	FromAccountID []byte
	ToAccountID   []byte
	Sealed        []byte
	CreatedMs     int64
	DeclinedMs    *int64
	Withdrawn     int64
}

type outgoingRow struct {
	ID          []byte
	ToAccountID []byte
	ToUsername  string
	CreatedMs   int64
}

type incomingRow struct {
	ID            []byte
	FromAccountID []byte
	Sealed        []byte
	CreatedMs     int64
	Username      string
}

type friendshipRow struct {
	CreatedMs int64
	RequestID []byte
}

type friendRow struct {
	FriendAccountID []byte
	CreatedMs       int64
	ChainSeq        int64
	Username        string
}

type helloRow struct {
	FriendAccountID []byte
	Hello           []byte
}

type friendsQueries interface {
	putCard(ctx context.Context, accountID, card, signature, aikPublic []byte, updatedMs int64) error
	getCard(ctx context.Context, accountID []byte) (cardRow, error)
	listHandoverLinks(ctx context.Context, accountID []byte, maxRows int32) ([]handoverRow, error)
	getUsernameOf(ctx context.Context, accountID []byte) (string, error)
	getUsernameAccount(ctx context.Context, username string) ([]byte, error)
	lockUsername(ctx context.Context, username string) (usernameRow, error)
	insertUsername(ctx context.Context, username string, accountID []byte) error
	takeUsername(ctx context.Context, username string, accountID []byte) (int64, error)
	holdUsername(ctx context.Context, accountID []byte, heldUntilMs int64) (int64, error)
	disownUsernames(ctx context.Context, accountID []byte) error
	insertInvite(ctx context.Context, r inviteRow) error
	getInvite(ctx context.Context, id []byte) (inviteRow, error)
	listOpenInvites(ctx context.Context, inviterAccountID []byte, nowMs int64) ([]inviteRow, error)
	useInvite(ctx context.Context, id []byte, nowMs int64) (int64, error)
	deleteInvite(ctx context.Context, id, inviterAccountID []byte) (int64, error)
	insertFriendRequest(ctx context.Context, id, fromAccountID, toAccountID []byte, toUsername string, sealed []byte, createdMs int64, declinedMs *int64) error
	getFriendRequest(ctx context.Context, id []byte) (requestRow, error)
	getFriendRequestBetween(ctx context.Context, fromAccountID, toAccountID []byte) (requestRow, error)
	deleteFriendRequest(ctx context.Context, id []byte) error
	declineFriendRequest(ctx context.Context, id []byte, declinedMs int64) error
	withdrawFriendRequest(ctx context.Context, id []byte) error
	listOutgoingRequests(ctx context.Context, fromAccountID []byte, sinceMs int64) ([]outgoingRow, error)
	listIncomingRequests(ctx context.Context, toAccountID []byte, sinceMs int64, maxRows, skip int32) ([]incomingRow, error)
	insertFriendship(ctx context.Context, accountID, friendAccountID []byte, createdMs int64, requestID, hello []byte) error
	getFriendship(ctx context.Context, accountID, friendAccountID []byte) (friendshipRow, error)
	getAcceptedRequest(ctx context.Context, friendAccountID, requestID []byte) ([]byte, error)
	deleteFriendship(ctx context.Context, accountID, friendAccountID []byte) (int64, error)
	setFriendHello(ctx context.Context, accountID, friendAccountID, hello []byte) (int64, error)
	countFriends(ctx context.Context, accountID []byte) (int64, error)
	listFriendIDs(ctx context.Context, accountID []byte) ([][]byte, error)
	listFriends(ctx context.Context, accountID []byte) ([]friendRow, error)
	listFriendHellos(ctx context.Context, accountID []byte, maxRows, skip int32) ([]helloRow, error)
	insertBlock(ctx context.Context, blockerAccountID, blockedAccountID []byte, createdMs int64) error
	deleteBlock(ctx context.Context, blockerAccountID, blockedAccountID []byte) (int64, error)
	countBlock(ctx context.Context, blockerAccountID, blockedAccountID []byte) (int64, error)
	listBlocks(ctx context.Context, blockerAccountID []byte) ([][]byte, error)
}

// PutCard stores an account's card, signed by the AIK in force. check
// verifies that under the account's lock, given that AIK and link 0's.
func (d *DB) PutCard(ctx context.Context, by Actor, c Card, check func(aik, genesis []byte) error) error {
	return d.actorTx(ctx, by, nil, func(t *txn, accounts map[ids.ID]Account) error {
		genesis, err := t.q.getSignerAIK(ctx, by.Account[:], 0)
		if err != nil {
			return err
		}
		aik := accounts[by.Account].AIK
		if err := check(aik, genesis); err != nil {
			return err
		}
		if err := t.q.putCard(ctx, by.Account[:], c.Card, c.Signature, aik, by.NowMs); err != nil {
			return err
		}
		t.friendsChanged(by.Account)
		return t.tellFriends(ctx, by.Account)
	})
}

// tellFriends notes that something an account's friends see of it changed.
func (t *txn) tellFriends(ctx context.Context, account ids.ID) error {
	rows, err := t.q.listFriendIDs(ctx, account[:])
	if err != nil {
		return err
	}
	friends, err := toIDs(rows)
	if err != nil {
		return err
	}
	t.friendsChanged(friends...)
	return nil
}

// Card returns an account's card, if it is signed by the AIK in force, with
// the removals that led there from link 0.
func (d *DB) Card(ctx context.Context, account ids.ID) (Card, []HandoverLink, error) {
	q := d.b.q()
	c, err := q.getCard(ctx, account[:])
	if err != nil {
		return Card{}, nil, err
	}
	rows, err := q.listHandoverLinks(ctx, account[:], MaxHandovers+1)
	if err != nil {
		return Card{}, nil, err
	}
	if len(rows) > MaxHandovers {
		return Card{}, nil, ErrNotFound
	}
	links := make([]HandoverLink, len(rows))
	for i, r := range rows {
		links[i] = HandoverLink{Seq: uint64(r.Seq), Payload: r.SignedPayload}
	}
	return Card{Card: c.Card, Signature: c.Signature}, links, nil
}

// SetUsername gives an account a name, and holds the one it had. It needs a
// card in force (ErrNotFound). A name another account has, or gave up less
// than UsernameHoldMs ago, is ErrUsernameTaken.
func (d *DB) SetUsername(ctx context.Context, by Actor, name string) error {
	return d.actorTx(ctx, by, nil, func(t *txn, _ map[ids.ID]Account) error {
		if _, err := t.q.getCard(ctx, by.Account[:]); err != nil {
			return err
		}
		if cur, err := t.q.getUsernameOf(ctx, by.Account[:]); err == nil && cur == name {
			return nil
		} else if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		r, err := t.q.lockUsername(ctx, name)
		exists := err == nil
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		if exists && (r.HeldUntilMs == nil || (by.NowMs < *r.HeldUntilMs && string(r.AccountID) != string(by.Account[:]))) {
			return ErrUsernameTaken
		}
		if _, err := t.q.holdUsername(ctx, by.Account[:], by.NowMs+UsernameHoldMs); err != nil {
			return err
		}
		if exists {
			_, err = t.q.takeUsername(ctx, name, by.Account[:])
		} else {
			err = t.q.insertUsername(ctx, name, by.Account[:])
		}
		if d.b.isUnique(err) {
			return ErrUsernameTaken // taken since it was looked up
		}
		if err != nil {
			return err
		}
		t.friendsChanged(by.Account)
		return t.tellFriends(ctx, by.Account)
	})
}

// ReleaseUsername gives up an account's name, if it has one, and holds it.
func (d *DB) ReleaseUsername(ctx context.Context, by Actor) error {
	return d.actorTx(ctx, by, nil, func(t *txn, _ map[ids.ID]Account) error {
		n, err := t.q.holdUsername(ctx, by.Account[:], by.NowMs+UsernameHoldMs)
		if err != nil || n == 0 {
			return err
		}
		t.friendsChanged(by.Account)
		return t.tellFriends(ctx, by.Account)
	})
}

// AccountByUsername finds the account that has a name, for a reader it has
// not blocked.
func (d *DB) AccountByUsername(ctx context.Context, reader ids.ID, name string) (ids.ID, error) {
	b, err := d.b.q().getUsernameAccount(ctx, name)
	if err != nil {
		return ids.ID{}, err
	}
	return d.unlessBlocked(ctx, b, reader)
}

func (d *DB) unlessBlocked(ctx context.Context, account []byte, reader ids.ID) (ids.ID, error) {
	id, err := ids.FromBytes(account)
	if err != nil {
		return ids.ID{}, err
	}
	if n, err := d.b.q().countBlock(ctx, id[:], reader[:]); err != nil {
		return ids.ID{}, err
	} else if n > 0 {
		return ids.ID{}, ErrNotFound
	}
	return id, nil
}

// CreateInvite stores an invite. The same invite again changes nothing.
func (d *DB) CreateInvite(ctx context.Context, by Actor, inv NewInvite) error {
	return d.actorTx(ctx, by, nil, func(t *txn, _ map[ids.ID]Account) error {
		old, err := t.q.getInvite(ctx, inv.ID[:])
		if err == nil {
			if string(old.InviterAccountID) == string(by.Account[:]) && subtle.ConstantTimeCompare(old.SecretHash, inv.SecretHash) == 1 {
				return nil
			}
			return ErrIDInUse
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		open, err := t.q.listOpenInvites(ctx, by.Account[:], by.NowMs)
		if err != nil {
			return err
		}
		if len(open) >= MaxOpenInvites {
			return &LimitError{LimitInvites}
		}
		err = t.q.insertInvite(ctx, inviteRow{ID: inv.ID.Bytes(), InviterAccountID: by.Account.Bytes(), SecretHash: inv.SecretHash,
			CreatedMs: by.NowMs, ExpiresMs: inv.ExpiresMs, UsesLeft: int64(inv.Uses)})
		if d.b.isUnique(err) {
			return ErrIDInUse
		}
		if err != nil {
			return err
		}
		t.friendsChanged(by.Account)
		return nil
	})
}

// Inviter returns the account behind an open invite, for a reader it has not
// blocked.
func (d *DB) Inviter(ctx context.Context, reader, id ids.ID, nowMs int64) (ids.ID, error) {
	r, err := d.b.q().getInvite(ctx, id[:])
	if err != nil {
		return ids.ID{}, err
	}
	if r.UsesLeft < 1 || nowMs >= r.ExpiresMs {
		return ids.ID{}, ErrNotFound
	}
	return d.unlessBlocked(ctx, r.InviterAccountID, reader)
}

// DeleteInvite withdraws an account's invite, if it is there.
func (d *DB) DeleteInvite(ctx context.Context, by Actor, id ids.ID) error {
	return d.actorTx(ctx, by, nil, func(t *txn, _ map[ids.ID]Account) error {
		n, err := t.q.deleteInvite(ctx, id[:], by.Account[:])
		if err == nil && n > 0 {
			t.friendsChanged(by.Account)
		}
		return err
	})
}

// between reads the request one account sent another, or nil.
func (t *txn) between(ctx context.Context, from, to ids.ID) (*requestRow, error) {
	r, err := t.q.getFriendRequestBetween(ctx, from[:], to[:])
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// asked reports whether a request still stands, as its sender sees it.
func (r *requestRow) asked(nowMs int64) bool {
	return r != nil && r.Withdrawn == 0 && nowMs < r.CreatedMs+RequestLifeMs
}

func (t *txn) blocked(ctx context.Context, blocker, blocked ids.ID) (bool, error) {
	n, err := t.q.countBlock(ctx, blocker[:], blocked[:])
	return n > 0, err
}

// checkFriendLimits refuses a friendship either account has no room for.
func (t *txn) checkFriendLimits(ctx context.Context, accounts map[ids.ID]Account, limit func(plan string) int) error {
	for id, a := range accounts {
		n, err := t.q.countFriends(ctx, id[:])
		if err != nil {
			return err
		}
		if n >= int64(limit(a.Plan)) {
			return &LimitError{LimitFriends}
		}
	}
	return nil
}

// RequestFriend asks an account to be friends and reports whether they now
// are (spec/v1/friends.md, "Requests"). limit gives a plan's friends limit.
//
// Its answer never tells the asker that the other account declined or
// blocked them: such a request is stored, listed and counted like any other
// and only its target never sees it.
func (d *DB) RequestFriend(ctx context.Context, by Actor, r NewFriendRequest, limit func(plan string) int) (friends bool, err error) {
	err = d.actorTx(ctx, by, []ids.ID{r.To}, func(t *txn, accounts map[ids.ID]Account) error {
		friends = false
		me, to := by.Account, r.To
		if f, err := t.q.getFriendship(ctx, me[:], to[:]); err == nil {
			if string(f.RequestID) == string(r.ID[:]) {
				friends = true // a retry of the request that made it
				return nil
			}
			return ErrAlreadyFriends
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		mine, err := t.between(ctx, me, to)
		if err != nil {
			return err
		}
		if r.Invite == nil && mine.asked(by.NowMs) && string(mine.ID) == string(r.ID[:]) {
			return nil
		}
		if iBlocked, err := t.blocked(ctx, me, to); err != nil {
			return err
		} else if iBlocked {
			return ErrNotFound // unblock first
		}
		blockedMe, err := t.blocked(ctx, to, me)
		if err != nil {
			return err
		}
		if r.Invite != nil {
			if err := t.checkInvite(ctx, r, blockedMe); err != nil {
				return err
			}
		} else {
			named, err := t.q.getUsernameAccount(ctx, r.Username)
			if err != nil {
				return err
			}
			if string(named) != string(to[:]) {
				return ErrNotFound
			}
		}
		if err := t.checkFriendLimits(ctx, accounts, limit); err != nil {
			return err
		}
		theirs, err := t.between(ctx, to, me)
		if err != nil {
			return err
		}
		crossing := theirs.asked(by.NowMs)
		if r.Invite != nil || (crossing && !blockedMe) {
			if r.Invite != nil {
				if n, err := t.q.useInvite(ctx, r.Invite.ID[:], by.NowMs); err != nil {
					return err
				} else if n != 1 {
					return ErrNotFound
				}
			}
			m := match{a: me, b: to, aRequest: r.ID.Bytes(), aHello: r.Sealed}
			if crossing {
				m.bRequest, m.bHello = theirs.ID, theirs.Sealed
			}
			friends = true
			return t.makeFriends(ctx, m)
		}
		if mine.asked(by.NowMs) {
			return nil // it stands; asking again changes nothing
		}
		sent, err := t.q.listOutgoingRequests(ctx, me[:], by.NowMs-RequestLifeMs)
		if err != nil {
			return err
		}
		if len(sent) >= MaxSentRequests {
			return &LimitError{LimitFriendRequests}
		}
		var declined *int64
		if mine != nil {
			if mine.DeclinedMs != nil && by.NowMs < *mine.DeclinedMs+RequestLifeMs {
				declined = mine.DeclinedMs
			}
			if err := t.q.deleteFriendRequest(ctx, mine.ID); err != nil {
				return err
			}
		}
		if blockedMe && declined == nil {
			declined = &by.NowMs
		}
		err = t.q.insertFriendRequest(ctx, r.ID[:], me[:], to[:], r.Username, r.Sealed, by.NowMs, declined)
		if d.b.isUnique(err) {
			return ErrIDInUse
		}
		if err != nil {
			return err
		}
		t.friendsChanged(me)
		if declined == nil {
			t.friendsChanged(to)
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return friends, nil
}

// checkInvite requires an open invite of the account asked and its secret.
func (t *txn) checkInvite(ctx context.Context, r NewFriendRequest, blocked bool) error {
	inv, err := t.q.getInvite(ctx, r.Invite.ID[:])
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(inv.SecretHash, r.Invite.SecretHash) != 1 || blocked ||
		string(inv.InviterAccountID) != string(r.To[:]) || inv.UsesLeft < 1 || t.nowMs >= inv.ExpiresMs {
		return ErrNotFound
	}
	return nil
}

// match is two accounts becoming friends, with the request and hello each
// sent, if it did.
type match struct {
	a, b     ids.ID
	aRequest []byte
	aHello   []byte
	bRequest []byte
	bHello   []byte
}

// makeFriends writes both sides of a friendship and drops the requests
// between the two.
func (t *txn) makeFriends(ctx context.Context, m match) error {
	for _, pair := range [][2]ids.ID{{m.a, m.b}, {m.b, m.a}} {
		r, err := t.between(ctx, pair[0], pair[1])
		if err != nil {
			return err
		}
		if r != nil {
			if err := t.q.deleteFriendRequest(ctx, r.ID); err != nil {
				return err
			}
		}
	}
	if err := t.q.insertFriendship(ctx, m.a[:], m.b[:], t.nowMs, m.aRequest, m.bHello); err != nil {
		return err
	}
	if err := t.q.insertFriendship(ctx, m.b[:], m.a[:], t.nowMs, m.bRequest, m.aHello); err != nil {
		return err
	}
	t.friendsChanged(m.a, m.b)
	return nil
}

// AcceptFriend accepts a request with the accepting account's own hello.
// Accepting it again changes nothing.
func (d *DB) AcceptFriend(ctx context.Context, by Actor, id ids.ID, sealed []byte, limit func(plan string) int) error {
	r, err := d.b.q().getFriendRequest(ctx, id[:])
	if errors.Is(err, ErrNotFound) {
		_, err = d.b.q().getAcceptedRequest(ctx, by.Account[:], id[:])
		return err
	}
	if err != nil {
		return err
	}
	from, err := ids.FromBytes(r.FromAccountID)
	if err != nil {
		return err
	}
	if string(r.ToAccountID) != string(by.Account[:]) {
		return ErrNotFound
	}
	return d.actorTx(ctx, by, []ids.ID{from}, func(t *txn, accounts map[ids.ID]Account) error {
		r, err := t.between(ctx, from, by.Account)
		if err != nil {
			return err
		}
		if r == nil || string(r.ID) != string(id[:]) {
			// Another of the account's devices may have been first.
			_, err := t.q.getAcceptedRequest(ctx, by.Account[:], id[:])
			return err
		}
		if !r.asked(by.NowMs) || r.DeclinedMs != nil {
			return ErrNotFound
		}
		if err := t.checkFriendLimits(ctx, accounts, limit); err != nil {
			return err
		}
		return t.makeFriends(ctx, match{a: from, b: by.Account, aRequest: r.ID, aHello: r.Sealed, bHello: sealed})
	})
}

// DropFriendRequest declines a request sent to the account or withdraws one
// it sent. Neither the caller nor the other side learns whether there was
// one to drop, or that it was declined.
func (d *DB) DropFriendRequest(ctx context.Context, by Actor, id ids.ID) error {
	r, err := d.b.q().getFriendRequest(ctx, id[:])
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	from, err := ids.FromBytes(r.FromAccountID)
	if err != nil {
		return err
	}
	to, err := ids.FromBytes(r.ToAccountID)
	if err != nil {
		return err
	}
	if by.Account != from && by.Account != to {
		return nil
	}
	err = d.actorTx(ctx, by, []ids.ID{from, to}, func(t *txn, _ map[ids.ID]Account) error {
		r, err := t.between(ctx, from, to)
		if err != nil || r == nil || string(r.ID) != string(id[:]) {
			return err
		}
		if by.Account == to {
			t.friendsChanged(to)
			return t.q.declineFriendRequest(ctx, r.ID, by.NowMs)
		}
		return t.withdraw(ctx, r, from, to)
	})
	if errors.Is(err, ErrNotFound) {
		return nil // the other account is gone, and the request with it
	}
	return err
}

// withdraw takes back a request. One already declined keeps its row, so that
// asking again does not bring it before the same person.
func (t *txn) withdraw(ctx context.Context, r *requestRow, from, to ids.ID) error {
	t.friendsChanged(from)
	if r.DeclinedMs != nil {
		return t.q.withdrawFriendRequest(ctx, r.ID)
	}
	t.friendsChanged(to)
	return t.q.deleteFriendRequest(ctx, r.ID)
}

// SetHello stores the hello an account answers a new friend with.
func (d *DB) SetHello(ctx context.Context, by Actor, friend ids.ID, sealed []byte) error {
	return d.actorTx(ctx, by, []ids.ID{friend}, func(t *txn, _ map[ids.ID]Account) error {
		n, err := t.q.setFriendHello(ctx, friend[:], by.Account[:], sealed)
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrNotFound
		}
		t.friendsChanged(friend)
		return nil
	})
}

// Unfriend ends a friendship, if there is one, and with block keeps the
// other account from reaching this one. The two are taken out of each
// other's groups and the letters waiting between them are dropped.
func (d *DB) Unfriend(ctx context.Context, by Actor, other ids.ID, block bool) error {
	err := d.actorTx(ctx, by, []ids.ID{other}, func(t *txn, _ map[ids.ID]Account) error {
		me := by.Account
		n, err := t.q.deleteFriendship(ctx, me[:], other[:])
		if err != nil {
			return err
		}
		if _, err := t.q.deleteFriendship(ctx, other[:], me[:]); err != nil {
			return err
		}
		if n > 0 {
			t.friendsChanged(me, other)
		}
		if block {
			if err := t.block(ctx, me, other); err != nil {
				return err
			}
		}
		if err := t.partGroups(ctx, me, other); err != nil {
			return err
		}
		return t.partLetters(ctx, me, other)
	})
	if errors.Is(err, ErrNotFound) && !block {
		return nil // no such account, so no such friend
	}
	return err
}

func (t *txn) block(ctx context.Context, me, other ids.ID) error {
	if already, err := t.blocked(ctx, me, other); err != nil || already {
		return err
	}
	blocks, err := t.q.listBlocks(ctx, me[:])
	if err != nil {
		return err
	}
	if len(blocks) >= MaxBlocks {
		return &LimitError{LimitBlocks}
	}
	if err := t.q.insertBlock(ctx, me[:], other[:], t.nowMs); err != nil {
		return err
	}
	t.friendsChanged(me)
	if theirs, err := t.between(ctx, other, me); err != nil {
		return err
	} else if theirs != nil {
		if err := t.q.declineFriendRequest(ctx, theirs.ID, t.nowMs); err != nil {
			return err
		}
	}
	mine, err := t.between(ctx, me, other)
	if err != nil || mine == nil {
		return err
	}
	return t.withdraw(ctx, mine, me, other)
}

// partLetters drops the letters each account sent the other's devices.
func (t *txn) partLetters(ctx context.Context, a, b ids.ID) error {
	for _, p := range [][2]ids.ID{{a, b}, {b, a}} {
		devs, err := t.activeDevices(ctx, p[0])
		if err != nil {
			return err
		}
		for _, dev := range devs {
			box := t.box(dev)
			box.lettersFrom = append(box.lettersFrom, p[1])
		}
	}
	return nil
}

// Unblock lets an account reach this one again, if it was blocked.
func (d *DB) Unblock(ctx context.Context, by Actor, other ids.ID) error {
	return d.actorTx(ctx, by, nil, func(t *txn, _ map[ids.ID]Account) error {
		n, err := t.q.deleteBlock(ctx, by.Account[:], other[:])
		if err == nil && n > 0 {
			t.friendsChanged(by.Account)
		}
		return err
	})
}

// MayReadChain reports whether an account may read another's chain: a friend
// may, and so may one that shares a group with it.
func (d *DB) MayReadChain(ctx context.Context, reader, account ids.ID) (bool, error) {
	if reader == account {
		return true, nil
	}
	_, err := d.b.q().getFriendship(ctx, reader[:], account[:])
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return false, err
	}
	n, err := d.b.q().countSharedGroups(ctx, reader[:], account[:])
	return n > 0, err
}

// Friends reads everything about an account's friends.
func (d *DB) Friends(ctx context.Context, account ids.ID, nowMs int64) (Friends, error) {
	q := d.b.q()
	var f Friends
	var err error
	if f.Username, err = q.getUsernameOf(ctx, account[:]); err != nil && !errors.Is(err, ErrNotFound) {
		return f, err
	}
	if _, err = q.getCard(ctx, account[:]); err == nil {
		f.HasCard = true
	} else if !errors.Is(err, ErrNotFound) {
		return f, err
	}
	if f.Friends, err = listFriends(ctx, q, account); err != nil {
		return f, err
	}
	since := nowMs - RequestLifeMs
	if f.Incoming, err = listIncoming(ctx, q, account, since); err != nil {
		return f, err
	}
	out, err := q.listOutgoingRequests(ctx, account[:], since)
	if err != nil {
		return f, err
	}
	for _, r := range out {
		o := OutgoingRequest{ToUsername: r.ToUsername, CreatedMs: r.CreatedMs}
		if o.ID, err = ids.FromBytes(r.ID); err != nil {
			return f, err
		}
		if o.To, err = ids.FromBytes(r.ToAccountID); err != nil {
			return f, err
		}
		f.Outgoing = append(f.Outgoing, o)
	}
	blocks, err := q.listBlocks(ctx, account[:])
	if err != nil {
		return f, err
	}
	if f.Blocked, err = toIDs(blocks); err != nil {
		return f, err
	}
	invites, err := q.listOpenInvites(ctx, account[:], nowMs)
	if err != nil {
		return f, err
	}
	for _, r := range invites {
		inv := Invite{Inviter: account, CreatedMs: r.CreatedMs, ExpiresMs: r.ExpiresMs, UsesLeft: int(r.UsesLeft)}
		if inv.ID, err = ids.FromBytes(r.ID); err != nil {
			return f, err
		}
		f.Invites = append(f.Invites, inv)
	}
	return f, nil
}

// listFriends lists every friend, the newest first, with the hellos of as
// many as fit in maxSealedBytes. They are read a few at a time so that no
// more than that is ever held.
func listFriends(ctx context.Context, q queries, account ids.ID) ([]Friend, error) {
	rows, err := q.listFriends(ctx, account[:])
	if err != nil {
		return nil, err
	}
	out := make([]Friend, len(rows))
	at := make(map[ids.ID]int, len(rows))
	for i, r := range rows {
		id, err := ids.FromBytes(r.FriendAccountID)
		if err != nil {
			return nil, err
		}
		out[i] = Friend{Account: id, SinceMs: r.CreatedMs, Username: r.Username, HeadSeq: uint64(r.ChainSeq)}
		at[id] = i
	}
	total := 0
	for skip := int32(0); int(skip) < len(rows); skip += sealedPage {
		page, err := q.listFriendHellos(ctx, account[:], sealedPage, skip)
		if err != nil {
			return nil, err
		}
		for _, r := range page {
			id, err := ids.FromBytes(r.FriendAccountID)
			if err != nil {
				return nil, err
			}
			if total += len(r.Hello); total > maxSealedBytes {
				return out, nil
			}
			if i, ok := at[id]; ok {
				out[i].Hello = r.Hello
			}
		}
		if len(page) < sealedPage {
			break
		}
	}
	return out, nil
}

// listIncoming lists the newest requests that fit in maxSealedBytes.
func listIncoming(ctx context.Context, q queries, account ids.ID, sinceMs int64) ([]IncomingRequest, error) {
	var out []IncomingRequest
	total := 0
	for skip := int32(0); skip < maxIncoming; skip += sealedPage {
		page, err := q.listIncomingRequests(ctx, account[:], sinceMs, sealedPage, skip)
		if err != nil {
			return nil, err
		}
		for _, r := range page {
			if total += len(r.Sealed); total > maxSealedBytes {
				return out, nil
			}
			in := IncomingRequest{FromUsername: r.Username, Sealed: r.Sealed, CreatedMs: r.CreatedMs}
			if in.ID, err = ids.FromBytes(r.ID); err != nil {
				return nil, err
			}
			if in.From, err = ids.FromBytes(r.FromAccountID); err != nil {
				return nil, err
			}
			out = append(out, in)
		}
		if len(page) < sealedPage {
			break
		}
	}
	return out, nil
}

// leave prepares an account's deletion: its names are held for no one, its
// groups end or lose its devices, its mail to others goes, and its friends
// are told. The rest goes by cascade.
func (t *txn) leave(ctx context.Context, account ids.ID) error {
	if err := t.tellFriends(ctx, account); err != nil {
		return err
	}
	if _, err := t.q.holdUsername(ctx, account[:], t.nowMs+UsernameHoldMs); err != nil {
		return err
	}
	if err := t.q.disownUsernames(ctx, account[:]); err != nil {
		return err
	}
	if err := t.leaveGroups(ctx, account); err != nil {
		return err
	}
	devs, err := t.activeDevices(ctx, account)
	if err != nil {
		return err
	}
	for _, dev := range devs {
		t.box(dev).wipe = true
	}
	rows, err := t.q.listDevicesWithMailFrom(ctx, account[:])
	if err != nil {
		return err
	}
	others, err := toIDs(rows)
	if err != nil {
		return err
	}
	for _, dev := range others {
		box := t.box(dev)
		box.allFrom = append(box.allFrom, account)
	}
	return t.flush(ctx)
}
