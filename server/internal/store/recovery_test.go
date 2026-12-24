package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain/chaintest"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
	"github.com/Ivorisnoob/koda-cloud/server/migrations"
)

func challenge(now int64) SpendChallenge {
	h := sha256.Sum256(ids.New().Bytes())
	return SpendChallenge{NonceHash: h[:], AcceptUntilMs: now + 60_000, NonceExpiresMs: now + 200_000, Now: func() int64 { return now }}
}

func grant(t *testing.T, db *DB, acct *chaintest.Account) []byte {
	t.Helper()
	ctx := context.Background()
	a, err := db.Account(ctx, acct.ID)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := db.b.q().getRecoveryPublic(ctx, a.ID[:])
	if err != nil {
		t.Fatal(err)
	}
	tok := sha256.Sum256(ids.New().Bytes())
	if _, err := db.CreateRecoveryGrant(ctx, NewRecoveryGrant{
		AccountID: acct.ID, RecoveryPublic: pub, TokenHash: tok[:], Challenge: challenge(2000), CreatedMs: 2000, ExpiresMs: 3000,
	}); err != nil {
		t.Fatal(err)
	}
	return tok[:]
}

func byGrant(l *cloudv1.ChainLink) VerifyFunc {
	return func(ctx context.Context, head chain.Head, _ string, led chain.Ledger) (*chain.Result, error) {
		return chain.VerifyAppend(ctx, head, l, NoDeviceLimit, led)
	}
}

func TestRecoveryGrant(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		acct, _ := newAccount(t, db, "grant")
		tok := grant(t, db, acct)
		if got, err := db.RecoveryGrant(ctx, tok, 2500); err != nil || got != acct.ID {
			t.Fatalf("grant: %v %v", got, err)
		}
		if _, err := db.RecoveryGrant(ctx, tok, 3000); !errors.Is(err, ErrSessionGone) {
			t.Fatalf("expired grant: %v", err)
		}
		// Racing appends with one grant: one device gets in.
		const n = 6
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := range n {
			a := *acct
			l := a.Add(chaintest.NewDevice(t.Name() + ids.New().String()))
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[i] = db.AppendLinkByGrant(ctx, acct.ID, tok, 2500, byGrant(l))
			}()
		}
		wg.Wait()
		ok := 0
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			// Losers see the grant spent, or the head moved under them.
			case errors.Is(err, ErrSessionGone), errors.Is(err, ErrConflict), apierr.CodeOf(err) == apierr.ChainConflict:
			default:
				t.Fatalf("append: %v", err)
			}
		}
		if ok != 1 {
			t.Fatalf("%d appends succeeded", ok)
		}
		if _, err := db.RecoveryGrant(ctx, tok, 2500); !errors.Is(err, ErrSessionGone) {
			t.Fatalf("grant not spent: %v", err)
		}
	})
}

func TestDeleteAccountLeavesNothing(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		acct, first := newAccount(t, db, "delete")
		second := chaintest.NewDevice(t.Name() + ids.New().String())
		if err := appendLink(t, db, acct, first, acct.Add(second)); err != nil {
			t.Fatal(err)
		}
		a := newSyncer(t, db, acct, first)
		if _, err := a.push(op("likes", 1, "x")); err != nil {
			t.Fatal(err)
		}
		if _, err := a.snapshot("likes", []FeedHead{{first.ID, "likes", 1}}, "snap"); err != nil {
			t.Fatal(err)
		}
		if err := db.Ack(ctx, acct.ID, second.ID, []FeedHead{{first.ID, "likes", 1}}, 2000); err != nil {
			t.Fatal(err)
		}
		tok := grant(t, db, acct)
		other, _ := newAccount(t, db, "survivor")

		if err := db.DeleteAccount(ctx, acct.ID, first.ID, a.tok, 2000, challenge(2000)); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Account(ctx, acct.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("account: %v", err)
		}
		for _, d := range []ids.ID{first.ID, second.ID} {
			if _, err := db.Device(ctx, d); !errors.Is(err, ErrNotFound) {
				t.Fatalf("device: %v", err)
			}
		}
		if _, err := db.Session(ctx, a.tok); !errors.Is(err, ErrNotFound) {
			t.Fatalf("session: %v", err)
		}
		if _, err := db.RecoveryGrant(ctx, tok, 2000); !errors.Is(err, ErrSessionGone) {
			t.Fatalf("grant: %v", err)
		}
		if s, err := db.Snapshots(ctx, acct.ID, ""); err != nil || len(s) != 0 {
			t.Fatalf("snapshots: %v %v", s, err)
		}
		if acks, err := db.Acks(ctx, acct.ID, second.ID); err != nil || len(acks) != 0 {
			t.Fatalf("acks: %v %v", acks, err)
		}
		if links, err := db.Links(ctx, acct.ID, 0, 10, 10); err != nil || len(links) != 0 {
			t.Fatalf("links: %v %v", links, err)
		}
		// Ops: the account's position counter is gone with it.
		if _, _, _, err := db.PullOps(ctx, acct.ID, second.ID, 0, 10, 1<<20); !errors.Is(err, ErrNotFound) {
			t.Fatalf("ops: %v", err)
		}
		if _, err := db.Account(ctx, other.ID); err != nil {
			t.Fatalf("another account went too: %v", err)
		}
		// A spent challenge cannot delete twice, and a second deletion finds
		// nothing.
		if err := db.DeleteAccount(ctx, acct.ID, first.ID, a.tok, 2000, challenge(2000)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("second delete: %v", err)
		}
	})
}

// Every table that holds account data is removed with its account: each one
// with an account_id or device_id column references accounts or devices with
// ON DELETE CASCADE, or, like the snapshot parts, references a table that
// does. Checked on the schema as the migrations leave it.
func TestAccountDataCascades(t *testing.T) {
	entries, err := migrations.SQLite.ReadDir("sqlite")
	if err != nil {
		t.Fatal(err)
	}
	create := regexp.MustCompile(`(?s)CREATE TABLE (\w+) \((.*?)\n\)`)
	drop := regexp.MustCompile(`DROP TABLE (\w+);`)
	tables := map[string]string{}
	for _, e := range entries {
		sql := readFile(t, migrations.SQLite, "sqlite/"+e.Name())
		for _, m := range drop.FindAllStringSubmatch(sql, -1) {
			delete(tables, m[1])
		}
		for _, m := range create.FindAllStringSubmatch(sql, -1) {
			tables[m[1]] = m[2]
		}
	}
	// Tables keyed by something other than an account, by design.
	exempt := map[string]bool{
		"accounts": true, "server_secrets": true, "schema_migrations": true,
		"used_challenges": true, "registration_codes": true,
		"pairing_mailboxes": true, "pairing_messages": true,
		// A deleted account's names stay held for a while, naming no account.
		"usernames": true,
		// A body goes with the last mail that names it.
		"mail_bodies": true,
	}
	for name, body := range tables {
		if exempt[name] {
			continue
		}
		holds := strings.Contains(body, "account") || strings.Contains(body, "device_id") || strings.Contains(body, "snapshot_id")
		if !holds {
			t.Errorf("%s: holds no account key; add it to the exemptions if that is by design", name)
			continue
		}
		if !strings.Contains(body, "ON DELETE CASCADE") {
			t.Errorf("%s: no ON DELETE CASCADE, so deleting an account would leave its rows", name)
		}
	}
}
