package store

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
)

func wide(string) GroupLimits { return GroupLimits{RoomSize: 10, OpenRooms: 10, SharedPlaylists: 10} }

// group makes a group of a kind and commits devices into it, and returns it
// at epoch 1.
func (p *person) group(kind GroupKind, add ...ids.ID) ids.ID {
	p.t.Helper()
	ctx, id := context.Background(), ids.New()
	if err := p.db.CreateGroup(ctx, p.at(2000), id, kind, wide); err != nil {
		p.t.Fatal(err)
	}
	c := Commit{Group: id, Commit: []byte("commit 0"), Added: add, Welcome: []byte("welcome")}
	if err := p.db.CommitGroup(ctx, p.at(2000), c, wide); err != nil {
		p.t.Fatal(err)
	}
	return id
}

func members(t *testing.T, db *DB, group ids.ID) []ids.ID {
	t.Helper()
	refs, err := db.GroupMembers(context.Background(), group)
	if err != nil {
		t.Fatal(err)
	}
	out := []ids.ID{}
	for _, r := range refs {
		out = append(out, r.Device)
	}
	return out
}

func countBodies(t *testing.T, db *DB, refs ...ids.ID) int {
	t.Helper()
	n := 0
	for _, dev := range refs {
		for _, m := range mailOf(t, db, dev) {
			if m.Body != nil {
				n++
			}
		}
	}
	return n
}

// Of two commits for one epoch the first wins; the other's sender is told,
// and finds the winner in its mail. A retry of the winner succeeds.
func TestCommitRace(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		a, b := newPerson(t, db, "owner"), newPerson(t, db, "friend")
		a2 := a.link("second")
		befriend(t, a, b)
		g := a.group(GroupActivity, a2.dev.ID, b.dev.ID)
		by := []*person{a, a2}
		commits := []Commit{{Group: g, Epoch: 1, Commit: []byte("one")}, {Group: g, Epoch: 1, Commit: []byte("two")}}
		errs := make([]error, 2)
		var wg sync.WaitGroup
		for i := range by {
			wg.Go(func() { errs[i] = db.CommitGroup(ctx, by[i].at(2000), commits[i], wide) })
		}
		wg.Wait()
		won := slices.Index(errs, nil)
		if won < 0 || !errors.Is(errs[1-won], ErrEpochConflict) {
			t.Fatalf("errors %v", errs)
		}
		lost := mailOf(t, db, by[1-won].dev.ID)
		if last := lost[len(lost)-1]; last.Kind != MailCommit || !bytes.Equal(last.Body, commits[won].Commit) || last.Epoch != 1 {
			t.Fatalf("the losing device was mailed %+v", last)
		}
		before := len(mailOf(t, db, b.dev.ID))
		if err := db.CommitGroup(ctx, by[won].at(2000), commits[won], wide); err != nil {
			t.Fatalf("retry: %v", err)
		}
		if after := len(mailOf(t, db, b.dev.ID)); after != before {
			t.Fatalf("a retry mailed the commit again: %d, %d", before, after)
		}
		if gs, err := db.Groups(ctx, b.dev.ID); err != nil || len(gs) != 1 || gs[0].Epoch != 2 || len(gs[0].Members) != 3 {
			t.Fatalf("groups: %+v, %v", gs, err)
		}
	})
}

// Only the owner's member devices commit and end a group, only members send
// to it, and only friends of the owner are added.
func TestGroupAuthorization(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		a, b, x := newPerson(t, db, "owner"), newPerson(t, db, "member"), newPerson(t, db, "stranger")
		befriend(t, a, b)
		g := a.group(GroupPlaylist, b.dev.ID)
		next := Commit{Group: g, Epoch: 1, Commit: []byte("c")}
		for _, p := range []*person{b, x, a.link("outside")} {
			if err := db.CommitGroup(ctx, p.at(2000), next, wide); !errors.Is(err, ErrNotAMember) {
				t.Fatalf("commit: %v", err)
			}
		}
		if err := db.SendGroupMessage(ctx, x.at(2000), g, 1, 0, []byte("m")); !errors.Is(err, ErrNotAMember) {
			t.Fatalf("a stranger's message: %v", err)
		}
		for _, p := range []*person{b, x} {
			if err := db.EndGroup(ctx, p.at(2000), g); !errors.Is(err, ErrNotAMember) {
				t.Fatalf("ending another's group: %v", err)
			}
			if err := db.SetGroupOwner(ctx, p.at(2000), g, p.id(), wide); !errors.Is(err, ErrNotAMember) {
				t.Fatalf("taking a group: %v", err)
			}
		}
		if err := db.SetGroupOwner(ctx, a.at(2000), g, x.id(), wide); !errors.Is(err, ErrNotFound) {
			t.Fatalf("handing a group to someone not in it: %v", err)
		}
		next.Added, next.Welcome = []ids.ID{x.dev.ID}, []byte("w")
		if err := db.CommitGroup(ctx, a.at(2000), next, wide); !errors.Is(err, ErrCannotAdd) {
			t.Fatalf("adding a stranger: %v", err)
		}
		next.Added = []ids.ID{ids.New()}
		if err := db.CommitGroup(ctx, a.at(2000), next, wide); !errors.Is(err, ErrCannotAdd) {
			t.Fatalf("adding a device nobody has: %v", err)
		}
		next.Group = ids.New()
		if err := db.CommitGroup(ctx, a.at(2000), next, wide); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a commit for no group: %v", err)
		}
		if _, err := db.ClaimKeyPackages(ctx, x.at(2000), a.id(), nil); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a stranger's claim: %v", err)
		}
		for reader, want := range map[*person]bool{a: true, b: true, x: false} {
			if ok, err := db.MayReadChain(ctx, reader.id(), a.id()); err != nil || ok != want {
				t.Fatalf("reading the chain: %v %v", ok, err)
			}
		}
		if err := db.CreateGroup(ctx, x.at(2000), g, GroupPlaylist, wide); !errors.Is(err, ErrIDInUse) {
			t.Fatalf("another's group id: %v", err)
		}
	})
}

func TestGroupLimits(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		tight := func(string) GroupLimits { return GroupLimits{RoomSize: 2, OpenRooms: 1, SharedPlaylists: 1} }
		a, b := newPerson(t, db, "a"), newPerson(t, db, "b")
		b2 := b.link("second")
		befriend(t, a, b)
		refused := func(err error, limit string) {
			t.Helper()
			var le *LimitError
			if !errors.As(err, &le) || le.Limit != limit {
				t.Fatalf("%v, want limit %s", err, limit)
			}
		}
		room := ids.New()
		for kind, limit := range map[GroupKind]string{GroupRoom: LimitOpenRooms, GroupPlaylist: LimitSharedPlaylists} {
			id := ids.New()
			if kind == GroupRoom {
				id = room
			}
			for range 2 {
				if err := db.CreateGroup(ctx, a.at(2000), id, kind, tight); err != nil {
					t.Fatal(err)
				}
			}
			refused(db.CreateGroup(ctx, a.at(2000), ids.New(), kind, tight), limit)
		}
		add := Commit{Group: room, Commit: []byte("c"), Welcome: []byte("w"), Added: []ids.ID{b.dev.ID, b2.dev.ID}}
		refused(db.CommitGroup(ctx, a.at(2000), add, tight), LimitRoomSize)
		add.Added = add.Added[:1]
		if err := db.CommitGroup(ctx, a.at(2000), add, tight); err != nil {
			t.Fatal(err)
		}
		// The new host's limits count, not the old one's.
		if err := db.CreateGroup(ctx, b.at(2000), ids.New(), GroupRoom, tight); err != nil {
			t.Fatal(err)
		}
		refused(db.SetGroupOwner(ctx, a.at(2000), room, b.id(), tight), LimitOpenRooms)
		for range 2 {
			if err := db.SetGroupOwner(ctx, a.at(2000), room, b.id(), wide); err != nil {
				t.Fatal(err)
			}
		}
		mail := mailOf(t, db, b.dev.ID)
		if last := mail[len(mail)-1]; last.Kind != MailOwnerChanged || last.From.Account != b.id() {
			t.Fatalf("mailed %+v", last)
		}
		if err := db.EndGroup(ctx, a.at(2000), room); !errors.Is(err, ErrNotAMember) {
			t.Fatalf("the former owner ended it: %v", err)
		}
	})
}

// A message with a slot replaces the same device's earlier one in the same
// group and slot, and nothing else.
func TestSlotReplacement(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		a, b := newPerson(t, db, "a"), newPerson(t, db, "b")
		a2 := a.link("second")
		befriend(t, a, b)
		g, h := a.group(GroupActivity, a2.dev.ID, b.dev.ID), a.group(GroupPlaylist, b.dev.ID)
		send := func(p *person, group ids.ID, slot int, body string) {
			t.Helper()
			if err := db.SendGroupMessage(ctx, p.at(2000), group, 1, slot, []byte(body)); err != nil {
				t.Fatal(err)
			}
		}
		send(a, g, 1, "old")
		send(a, g, 2, "other slot")
		send(a, g, 0, "no slot")
		send(a2, g, 1, "other device")
		send(a, h, 1, "other group")
		send(a, g, 1, "new")
		send(a, g, 1, "new") // a retry
		got := []string{}
		for _, m := range mailOf(t, db, b.dev.ID) {
			if m.Kind == MailMessage {
				got = append(got, string(m.Body))
			}
		}
		want := []string{"other slot", "no slot", "other device", "other group", "new"}
		if !slices.Equal(got, want) {
			t.Fatalf("waiting: %q, want %q", got, want)
		}
		if err := db.SendGroupMessage(ctx, a.at(2000), g, 0, 0, []byte("late")); !errors.Is(err, ErrEpochConflict) {
			t.Fatalf("a message for a past epoch: %v", err)
		}
	})
}

// A device's mail is bounded by count and by size, oldest out first, and
// its numbers never go back.
func TestMailLimits(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		a, b := newPerson(t, db, "a"), newPerson(t, db, "b")
		befriend(t, a, b)
		letter := func(size, n int) {
			t.Helper()
			err := db.changeTx(ctx, a.dev.ID, 2000, func(x *txn) error {
				for range n {
					x.send(DeviceRef{b.id(), b.dev.ID}, Mail{Kind: MailLetter, From: DeviceRef{a.id(), a.dev.ID}, LetterID: ids.New()}, 0, x.body(make([]byte, size)))
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		state := func() (first uint64, items, total int) {
			t.Helper()
			after := uint64(0)
			for {
				page, more, err := db.Mail(ctx, b.dev.ID, after)
				if err != nil {
					t.Fatal(err)
				}
				for _, m := range page {
					if first == 0 {
						first = m.N
					}
					if m.N <= after {
						t.Fatalf("%d after %d", m.N, after)
					}
					after = m.N
					items++
					total += len(m.Body)
				}
				if !more {
					return first, items, total
				}
			}
		}
		letter(1, MaxMailItems+5)
		if first, items, _ := state(); first != 6 || items != MaxMailItems {
			t.Fatalf("first %d of %d items", first, items)
		}
		const big = 512 << 10
		letter(big, MaxMailBytes/big+1)
		if _, items, total := state(); items != MaxMailBytes/big || total != MaxMailBytes {
			t.Fatalf("%d items, %d bytes", items, total)
		}
		if err := db.AckMail(ctx, b.dev.ID, 1<<62); err != nil {
			t.Fatal(err)
		}
		letter(1, 1)
		if first, items, _ := state(); items != 1 || first != uint64(MaxMailItems+5+MaxMailBytes/big+1+1) {
			t.Fatalf("after an ack: %d items from %d", items, first)
		}
	})
}

// Letters go to active devices of the two accounts only, once.
func TestLetters(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		a, b, x := newPerson(t, db, "a"), newPerson(t, db, "b"), newPerson(t, db, "x")
		a2 := a.link("second")
		copies := []LetterCopy{{b.dev.ID, []byte("for b")}, {a2.dev.ID, []byte("for a2")}}
		if err := db.SendLetter(ctx, a.at(2000), ids.New(), b.id(), copies); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a letter to a stranger: %v", err)
		}
		befriend(t, a, b)
		id := ids.New()
		for range 2 {
			if err := db.SendLetter(ctx, a.at(2000), id, b.id(), copies); err != nil {
				t.Fatal(err)
			}
		}
		if err := db.SendLetter(ctx, a.at(2000), ids.New(), b.id(), append(copies, LetterCopy{x.dev.ID, []byte("x")})); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a letter to a third account's device: %v", err)
		}
		got := mailOf(t, db, b.dev.ID)
		if len(got) != 1 || string(got[0].Body) != "for b" || got[0].LetterID != id || got[0].From != (DeviceRef{a.id(), a.dev.ID}) {
			t.Fatalf("b's mail: %+v", got)
		}
		if got := mailOf(t, db, a2.dev.ID); len(got) != 1 || string(got[0].Body) != "for a2" {
			t.Fatalf("a2's mail: %+v", got)
		}
	})
}

// Unfriending drops the letters between the two and takes each out of the
// other's groups, and touches nothing else.
func TestUnfriendParts(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		a, b, c := newPerson(t, db, "a"), newPerson(t, db, "b"), newPerson(t, db, "c")
		befriend(t, a, b)
		befriend(t, a, c)
		befriend(t, b, c)
		ours, theirs := a.group(GroupActivity, b.dev.ID, c.dev.ID), b.group(GroupPlaylist, a.dev.ID)
		shared := c.group(GroupPlaylist, a.dev.ID, b.dev.ID)
		for _, l := range []struct{ from, to *person }{{a, b}, {b, a}, {c, a}} {
			if err := db.SendLetter(ctx, l.from.at(2000), ids.New(), l.to.id(), []LetterCopy{{l.to.dev.ID, []byte("l")}}); err != nil {
				t.Fatal(err)
			}
		}
		var told Change
		db.Watch(func(ch Change) { told = ch })
		if err := db.Unfriend(ctx, a.at(2000), b.id(), false); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(told.Friends, b.id()) || !slices.Contains(told.Groups, ours) || !slices.Contains(told.Groups, theirs) || slices.Contains(told.Groups, shared) {
			t.Fatalf("told %+v", told)
		}
		db.Watch(nil)
		if m := members(t, db, ours); slices.Contains(m, b.dev.ID) || len(m) != 2 {
			t.Fatalf("our group: %v", m)
		}
		if m := members(t, db, theirs); !slices.Equal(m, []ids.ID{b.dev.ID}) {
			t.Fatalf("their group: %v", m)
		}
		if m := members(t, db, shared); len(m) != 3 {
			t.Fatalf("a third person's group: %v", m)
		}
		// a: the welcomes of theirs and shared, c's letter, out of theirs, b left ours.
		if got := kinds(mailOf(t, db, a.dev.ID)); !slices.Equal(got, []MailKind{MailWelcome, MailWelcome, MailLetter, MailGroupEnded, MailMemberLeft}) &&
			!slices.Equal(got, []MailKind{MailWelcome, MailWelcome, MailLetter, MailMemberLeft, MailGroupEnded}) {
			t.Fatalf("a's mail: %v", got)
		}
	})
}

// A removed device's mail, key packages and places in groups go with it, in
// the removal, and the owners of those groups are told.
func TestDeviceRemovalCleansUp(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		a, b := newPerson(t, db, "a"), newPerson(t, db, "b")
		b2 := b.link("second")
		befriend(t, a, b)
		g := a.group(GroupActivity, b.dev.ID, b2.dev.ID)
		room := b2.group(GroupRoom, a.dev.ID)
		list := b2.group(GroupPlaylist, a.dev.ID)
		if err := db.PutKeyPackages(ctx, b2.at(2000), [][]byte{[]byte("kp")}, []byte("last")); err != nil {
			t.Fatal(err)
		}
		if err := appendLink(t, db, b.acct, b.dev, b.acct.Remove(b2.dev)); err != nil {
			t.Fatal(err)
		}
		if got := mailOf(t, db, b2.dev.ID); len(got) != 0 {
			t.Fatalf("the removed device kept mail: %v", kinds(got))
		}
		if n, last, err := db.KeyPackages(ctx, b2.dev.ID, 2000); err != nil || n != 0 || last {
			t.Fatalf("key packages: %d %v %v", n, last, err)
		}
		if m := members(t, db, g); slices.Contains(m, b2.dev.ID) || len(m) != 2 {
			t.Fatalf("members: %v", m)
		}
		// Its room had no other host device and is over. Its playlist waits
		// for the owner.
		if m := members(t, db, room); len(m) != 0 {
			t.Fatalf("the room goes on: %v", m)
		}
		if m := members(t, db, list); !slices.Equal(m, []ids.ID{a.dev.ID}) {
			t.Fatalf("the playlist: %v", m)
		}
		var left, ended int
		for _, m := range mailOf(t, db, a.dev.ID) {
			if m.Kind == MailMemberLeft && m.From.Device == b2.dev.ID && m.GroupID == g {
				left++
			}
			if m.Kind == MailGroupEnded && m.GroupID == room {
				ended++
			}
		}
		if left != 1 || ended != 1 {
			t.Fatalf("a was told %d times that it left, %d that the room ended", left, ended)
		}
		if last := mailOf(t, db, b.dev.ID); last[len(last)-1].Kind != MailMemberLeft || last[len(last)-1].GroupID != list {
			t.Fatalf("the playlist's owner was told %v", kinds(last))
		}
	})
}

// Deleting an account ends its groups, leaves the others', and leaves none
// of its mail behind, not even a body.
func TestAccountDeletionLeavesGroups(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		a, b := newPerson(t, db, "a"), newPerson(t, db, "b")
		befriend(t, a, b)
		own, other := a.group(GroupPlaylist, b.dev.ID), b.group(GroupPlaylist, a.dev.ID)
		if err := db.SendLetter(ctx, a.at(2000), ids.New(), b.id(), []LetterCopy{{b.dev.ID, []byte("l")}}); err != nil {
			t.Fatal(err)
		}
		if countBodies(t, db, a.dev.ID, b.dev.ID) == 0 {
			t.Fatal("no bodies to lose")
		}
		if err := db.DeleteAccount(ctx, a.id(), a.dev.ID, a.tok, 2000, challenge(2000)); err != nil {
			t.Fatal(err)
		}
		if m := members(t, db, own); len(m) != 0 {
			t.Fatalf("its group goes on: %v", m)
		}
		if m := members(t, db, other); !slices.Equal(m, []ids.ID{b.dev.ID}) {
			t.Fatalf("the other's group: %v", m)
		}
		got := mailOf(t, db, b.dev.ID)
		if k := kinds(got); len(k) != 2 || !slices.Contains(k, MailGroupEnded) || !slices.Contains(k, MailMemberLeft) {
			t.Fatalf("b's mail: %v", k)
		}
		for _, m := range got {
			if !m.From.Account.IsZero() || m.Body != nil {
				t.Fatalf("a deleted account's mail: %+v", m)
			}
		}
		if n, err := db.b.q().deleteUnusedMailBodies(ctx, 1<<40); err != nil || (db.Dialect() == "sqlite" && n != 0) {
			t.Fatalf("%d bodies were left behind, %v", n, err)
		}
		if f := b.friends(2000); len(f.Friends) != 0 {
			t.Fatalf("still friends: %+v", f.Friends)
		}
	})
}

// One-time key packages are handed out once each, then the last-resort one,
// and an upload repeated late does not offer a used one again.
func TestKeyPackages(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		a, b := newPerson(t, db, "a"), newPerson(t, db, "b")
		befriend(t, a, b)
		one := [][]byte{[]byte("one"), []byte("two")}
		if err := db.PutKeyPackages(ctx, b.at(2000), one, []byte("last")); err != nil {
			t.Fatal(err)
		}
		claim := func(only ...ids.ID) string {
			t.Helper()
			got, err := db.ClaimKeyPackages(ctx, a.at(2000), b.id(), only)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) == 0 {
				return ""
			}
			return string(got[0].KeyPackage)
		}
		if got := claim(ids.New()); got != "" {
			t.Fatalf("a device not asked for: %q", got)
		}
		first, second := claim(b.dev.ID), claim()
		if first == second || first == "last" || second == "last" {
			t.Fatalf("claimed %q, %q", first, second)
		}
		if err := db.PutKeyPackages(ctx, b.at(2000), one, nil); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if got := claim(); got != "last" {
				t.Fatalf("claimed %q again", got)
			}
		}
		if err := db.PutKeyPackages(ctx, b.at(2000), nil, []byte("newer")); err != nil {
			t.Fatal(err)
		}
		if got := claim(); got != "newer" {
			t.Fatalf("claimed %q after the last resort was replaced", got)
		}
		if _, err := db.CleanFriends(ctx, 2000+KeyPackageLifeMs); err != nil {
			t.Fatal(err)
		}
		if n, last, err := db.KeyPackages(ctx, b.dev.ID, 2000); err != nil || n != 0 || last {
			t.Fatalf("stale key packages: %d %v %v", n, last, err)
		}
	})
}

// The janitor ends idle groups and drops mail past its life; a room whose
// host is gone ends on its own.
func TestGroupsAndMailExpire(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		a, b := newPerson(t, db, "a"), newPerson(t, db, "b")
		befriend(t, a, b)
		activity, list, room := a.group(GroupActivity, b.dev.ID), a.group(GroupPlaylist, b.dev.ID), a.group(GroupRoom, b.dev.ID)
		if owners, err := db.RoomOwners(ctx); err != nil || !slices.Contains(owners, a.id()) {
			t.Fatalf("room owners: %v %v", owners, err)
		}
		if err := db.EndRooms(ctx, a.id(), 2500); err != nil {
			t.Fatal(err)
		}
		if len(members(t, db, room)) != 0 || len(members(t, db, list)) != 2 {
			t.Fatal("ending the rooms of an account ended the wrong groups")
		}
		if _, err := db.CleanFriends(ctx, 2000+idleGroupMs[GroupActivity]); err != nil {
			t.Fatal(err)
		}
		if len(members(t, db, activity)) != 0 || len(members(t, db, list)) != 2 {
			t.Fatal("the janitor ended the wrong groups")
		}
		if got := mailOf(t, db, b.dev.ID); len(got) != 1 || got[0].Kind != MailGroupEnded || got[0].GroupID != activity {
			t.Fatalf("old mail: %v", kinds(got))
		}
	})
}
