package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
)

func TestAdmin(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		before, err := db.AdminCounts(ctx, 5000)
		if err != nil {
			t.Fatal(err)
		}
		a, _ := newAccount(t, db, "a")
		b, _ := newAccount(t, db, "b")

		c, err := db.AdminCounts(ctx, 5000)
		if err != nil {
			t.Fatal(err)
		}
		if c.Accounts != before.Accounts+2 || c.ActiveDevices != before.ActiveDevices+2 {
			t.Fatalf("counts %+v, before %+v", c, before)
		}

		// The newest accounts come first; both are on the default plan.
		list, err := db.AdminAccounts(ctx, MaxAdminAccounts, 0)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[ids.ID]AdminAccount{}
		for _, x := range list {
			seen[x.ID] = x
		}
		for _, id := range []ids.ID{a.ID, b.ID} {
			x, ok := seen[id]
			if !ok || x.Plan != "" || x.ActiveDevices != 1 || x.AllDevices != 1 || x.CreatedMs != 1000 {
				t.Fatalf("account %s: %+v %v", id, x, ok)
			}
		}
		if _, err := db.AdminAccounts(ctx, MaxAdminAccounts+1, 0); err == nil {
			t.Fatal("an unbounded page was accepted")
		}

		acct, devs, usage, err := db.AdminAccount(ctx, a.ID)
		if err != nil || acct.ID != a.ID || len(devs) != 1 || devs[0].RemovedMs != 0 || usage.Ops != 0 {
			t.Fatalf("%+v %+v %+v %v", acct, devs, usage, err)
		}

		// Plans: set, read back, and back to the default (stored as no plan).
		if err := db.AdminSetPlan(ctx, a.ID, "pro"); err != nil {
			t.Fatal(err)
		}
		if acct, _, _, _ := db.AdminAccount(ctx, a.ID); acct.Plan != "pro" {
			t.Fatalf("plan %q", acct.Plan)
		}
		if err := db.AdminSetPlan(ctx, a.ID, ""); err != nil {
			t.Fatal(err)
		}
		if acct, _, _, _ := db.AdminAccount(ctx, a.ID); acct.Plan != "" {
			t.Fatalf("plan %q", acct.Plan)
		}
		if err := db.AdminSetPlan(ctx, ids.New(), "pro"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("unknown account: %v", err)
		}

		// Sightings group each account's active devices.
		sight, err := db.AdminDeviceSightings(ctx)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, s := range sight {
			if s.AccountID == a.ID || s.AccountID == b.ID {
				n++
			}
		}
		if n != 2 {
			t.Fatalf("sightings %d", n)
		}

		// Activity counts the day the accounts were made (day 0: created at 1000 ms).
		act, err := db.AdminActivity(ctx, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(act.Accounts) == 0 || act.Accounts[0].Day != 0 || act.Accounts[0].N < 2 || len(act.Devices) == 0 {
			t.Fatalf("activity %+v", act)
		}

		// Registration codes: listed by hash, withdrawn once.
		h := sha256.Sum256([]byte(t.Name() + ids.New().String()))
		if err := db.CreateRegistrationCode(ctx, h[:], 2000, 9000); err != nil {
			t.Fatal(err)
		}
		codes, err := db.AdminRegistrationCodes(ctx)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, k := range codes {
			if bytes.Equal(k.Hash, h[:]) {
				found = k.CreatedMs == 2000 && k.ExpiresMs == 9000 && k.UsedMs == 0
			}
		}
		if !found {
			t.Fatalf("code not listed: %+v", codes)
		}
		if err := db.AdminDeleteRegistrationCode(ctx, h[:]); err != nil {
			t.Fatal(err)
		}
		if err := db.AdminDeleteRegistrationCode(ctx, h[:]); !errors.Is(err, ErrNotFound) {
			t.Fatalf("second withdrawal: %v", err)
		}

		// Friends: counted, with names and counts on the accounts and nothing
		// about who. Other tests may share the database, so by difference.
		was, err := db.AdminFriends(ctx, 5000)
		if err != nil {
			t.Fatal(err)
		}
		p, o := newPerson(t, db, "p"), newPerson(t, db, "o")
		befriend(t, p, o)
		p.group(GroupRoom)
		p.group(GroupPlaylist)
		if err := db.SendLetter(ctx, o.at(2000), ids.New(), p.id(), []LetterCopy{{p.dev.ID, []byte("for p")}}); err != nil {
			t.Fatal(err)
		}
		is, err := db.AdminFriends(ctx, 5000)
		if err != nil {
			t.Fatal(err)
		}
		if is.Friendships != was.Friendships+1 || is.WithFriends != was.WithFriends+2 || is.SharedPlaylists != was.SharedPlaylists+1 || is.PlaylistAccounts != was.PlaylistAccounts+1 {
			t.Fatalf("friends %+v, before %+v", is, was)
		}
		if is.Mail <= was.Mail || is.MailBytes <= was.MailBytes || is.MailDevices <= was.MailDevices || is.OldestMailMs == 0 {
			t.Fatalf("mail %+v, before %+v", is, was)
		}
		rooms, err := db.AdminRooms(ctx)
		if err != nil || len(rooms) == 0 || rooms[len(rooms)-1].Members < 1 {
			t.Fatalf("rooms %+v %v", rooms, err)
		}
		_, devs, usage, err = db.AdminAccount(ctx, p.id())
		if err != nil || usage.Friends != 1 || usage.Rooms != 1 || usage.SharedPlaylists != 1 || usage.Requests != 0 || len(devs) != 1 || devs[0].Mail == 0 {
			t.Fatalf("%+v %+v %v", usage, devs, err)
		}
		if act, err := db.AdminActivity(ctx, 0); err != nil || len(act.Friends) == 0 || act.Friends[0].N < 1 {
			t.Fatalf("friendships by day %+v %v", act.Friends, err)
		}
		for _, start := range []string{p.id().String(), p.id().String()[:9], usage.Username} {
			found, err := db.AdminFindAccounts(ctx, start, 10, 0)
			if err != nil || len(found) != 1 || found[0].ID != p.id() || found[0].Username != usage.Username || found[0].Friends != 1 {
				t.Fatalf("find %q: %+v %v", start, found, err)
			}
		}
		if found, err := db.AdminFindAccounts(ctx, "no_such_name", 10, 0); err != nil || len(found) != 0 {
			t.Fatalf("found %+v %v", found, err)
		}

		// Deleting takes everything of the account and nothing of another.
		if err := db.AdminDeleteAccount(ctx, a.ID); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := db.AdminAccount(ctx, a.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("deleted account read: %v", err)
		}
		if err := db.AdminDeleteAccount(ctx, a.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("second delete: %v", err)
		}
		if _, devs, _, err := db.AdminAccount(ctx, b.ID); err != nil || len(devs) != 1 {
			t.Fatalf("other account: %v %v", devs, err)
		}

		size, err := db.AdminDatabaseBytes(ctx)
		switch db.Dialect() {
		case "sqlite":
			if !errors.Is(err, ErrNoDatabaseSize) {
				t.Fatalf("sqlite size: %d %v", size, err)
			}
		default:
			if err != nil || size <= 0 {
				t.Fatalf("size: %d %v", size, err)
			}
		}
	})
}
