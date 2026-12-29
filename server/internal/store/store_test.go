package store

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"regexp"
	"slices"
	"sort"
	"sync"
	"testing"

	"github.com/Ivorisnoob/koda-cloud/server/internal/chain"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain/chaintest"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
	"github.com/Ivorisnoob/koda-cloud/server/migrations"
)

// The PostgreSQL suite runs when this is set to a database the tests may
// fill and leave behind, for example postgres://koda:koda@localhost/koda_test.
const pgEnv = "KODA_CLOUD_TEST_DATABASE_URL"

type opener func(t *testing.T) *DB

func dialects(t *testing.T) map[string]opener {
	m := map[string]opener{
		"sqlite": func(t *testing.T) *DB {
			db, err := OpenSQLite(context.Background(), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			return db
		},
	}
	if url := os.Getenv(pgEnv); url != "" {
		m["postgres"] = func(t *testing.T) *DB {
			db, err := OpenPostgres(context.Background(), url)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			return db
		}
	}
	return m
}

func eachDialect(t *testing.T, fn func(t *testing.T, db *DB)) {
	for name, open := range dialects(t) {
		t.Run(name, func(t *testing.T) { fn(t, open(t)) })
	}
}

// newAccount creates an account whose label is unique per test, so the
// PostgreSQL suite can share a database across runs.
func newAccount(t *testing.T, db *DB, label string) (*chaintest.Account, *chaintest.Device) {
	t.Helper()
	label = t.Name() + "/" + label + "/" + ids.New().String()
	first := chaintest.NewDevice(label + "/first")
	acct, g := chaintest.NewAccount(label, first)
	gl, err := chain.VerifyGenesis(acct.ID, g)
	if err != nil {
		t.Fatal(err)
	}
	err = db.CreateAccount(context.Background(), NewAccount{
		Genesis: gl, RecoveryPublic: recoveryKey(), RecoveryBundle: []byte("bundle"), NowMs: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	return acct, first
}

// recoveryKey is a fresh recovery public key: they are unique per account.
func recoveryKey() []byte { return append(ids.New().Bytes(), ids.New().Bytes()...) }

func verifier(l *cloudv1.ChainLink) VerifyFunc {
	return func(ctx context.Context, head chain.Head, plan string, led chain.Ledger) (*chain.Result, error) {
		return chain.VerifyAppend(ctx, head, l, 10, led)
	}
}

// appendLink appends as the device would: with a fresh session of its own.
func appendLink(t *testing.T, db *DB, acct *chaintest.Account, by *chaintest.Device, l *cloudv1.ChainLink) error {
	t.Helper()
	tok, err := session(t, db, acct, by)
	if err != nil {
		return err
	}
	_, err = db.AppendLink(context.Background(), acct.ID, by.ID, tok, 2000, chaintest.Bundle(l), keyUpdates(t, db, acct.ID, l), verifier(l))
	return err
}

// Key updates are stored with the link that carries them, for exactly the
// devices active after it, and go when their device is removed.
func TestKeyUpdatesFollowTheDevices(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		acct, first := newAccount(t, db, "key-updates")
		second := chaintest.NewDevice(t.Name() + "/second/" + ids.New().String())
		if err := appendLink(t, db, acct, first, acct.Add(second)); err != nil {
			t.Fatal(err)
		}
		if err := appendLink(t, db, acct, first, acct.Rotate()); err != nil {
			t.Fatal(err)
		}
		for _, d := range []*chaintest.Device{first, second} {
			got, err := db.KeyUpdates(ctx, acct.ID, d.ID, 0, 10)
			if err != nil || len(got) != 1 || got[0].Seq != 2 {
				t.Fatalf("%s after the rotation: %v, %v", d.Label, got, err)
			}
		}
		// Another account's device id finds nothing here.
		if got, _ := db.KeyUpdates(ctx, ids.New(), first.ID, 0, 10); len(got) != 0 {
			t.Fatalf("key updates under another account: %v", got)
		}
		if err := appendLink(t, db, acct, first, acct.Remove(second)); err != nil {
			t.Fatal(err)
		}
		if got, _ := db.KeyUpdates(ctx, acct.ID, second.ID, 0, 10); len(got) != 0 {
			t.Fatalf("a removed device kept its key updates: %v", got)
		}
		got, err := db.KeyUpdates(ctx, acct.ID, first.ID, 2, 10)
		if err != nil || len(got) != 1 || got[0].Seq != 3 {
			t.Fatalf("after the removal: %v, %v", got, err)
		}
	})
}

// keyUpdates returns the key updates a client sends with l: for a removal
// or rotation, one per device active after it, as the store lists them now.
func keyUpdates(t *testing.T, db *DB, accountID ids.ID, l *cloudv1.ChainLink) []KeyUpdate {
	t.Helper()
	active, err := db.ActiveDevices(context.Background(), accountID)
	if err != nil {
		t.Fatal(err)
	}
	var out []KeyUpdate
	for _, u := range chaintest.KeyUpdates(l, active) {
		id, err := ids.FromBytes(u.GetDeviceId())
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, KeyUpdate{DeviceID: id, Sealed: u.GetSealed()})
	}
	return out
}

func newSession(acct *chaintest.Account, d *chaintest.Device, nonce []byte) NewSession {
	tok := sha256.Sum256(ids.New().Bytes())
	return NewSession{
		TokenHash: tok[:], NonceHash: nonce, AcceptUntilMs: 5000, NonceExpiresMs: 9000,
		Now:       func() int64 { return 1000 },
		AccountID: acct.ID, DeviceID: d.ID, CreatedMs: 1000, ExpiresMs: 4000,
	}
}

func session(t *testing.T, db *DB, acct *chaintest.Account, d *chaintest.Device) ([]byte, error) {
	t.Helper()
	nonce := sha256.Sum256(ids.New().Bytes())
	s := newSession(acct, d, nonce[:])
	return s.TokenHash, db.CreateSession(context.Background(), s)
}

func TestAccountLifecycle(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		acct, first := newAccount(t, db, "life")
		got, err := db.Account(ctx, acct.ID)
		if err != nil || got.ChainSeq != 0 || got.Head != acct.Head {
			t.Fatalf("account %+v, %v", got, err)
		}

		second := chaintest.NewDevice(t.Name() + ids.New().String())
		if err := appendLink(t, db, acct, first, acct.Add(second)); err != nil {
			t.Fatal(err)
		}
		tok, err := session(t, db, acct, second)
		if err != nil {
			t.Fatal(err)
		}
		s, err := db.Session(ctx, tok)
		if err != nil || s.DeviceID != second.ID || s.DeviceRemoved {
			t.Fatalf("session %+v, %v", s, err)
		}

		// Removing the device deletes its sessions in the same transaction.
		if err := appendLink(t, db, acct, first, acct.Remove(second)); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Session(ctx, tok); !errors.Is(err, ErrNotFound) {
			t.Fatalf("session survived removal: %v", err)
		}
		if _, err := session(t, db, acct, second); !errors.Is(err, ErrDeviceRemoved) {
			t.Fatalf("session for removed device: %v", err)
		}
		// The removed device cannot append either.
		if err := appendLink(t, db, acct, second, acct.Rotate()); !errors.Is(err, ErrDeviceRemoved) {
			t.Fatalf("append by removed device: %v", err)
		}

		got, _ = db.Account(ctx, acct.ID)
		if got.ChainSeq != 2 || got.Epoch != 1 {
			t.Fatalf("head after removal: %+v", got)
		}
		links, err := db.Links(ctx, acct.ID, 1, got.ChainSeq, 10)
		if err != nil || len(links) != 2 || links[0].Seq != 1 || links[1].Seq != 2 {
			t.Fatalf("links %v %v", links, err)
		}
		active, err := db.ActiveDevices(ctx, acct.ID)
		if err != nil || !slices.Equal(active, []ids.ID{first.ID}) {
			t.Fatalf("active %v %v", active, err)
		}
	})
}

// A removal puts the new AIK in force and replaces the recovery bundle in the
// same transaction; the old AIK is refused from then on, a retry of the
// removal is harmless, and a device cannot remove itself.
func TestRemovalHandsOverAIK(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		acct, first := newAccount(t, db, "handover")
		second := chaintest.NewDevice(t.Name() + ids.New().String())
		third := chaintest.NewDevice(t.Name() + ids.New().String())
		if err := appendLink(t, db, acct, first, acct.Add(second)); err != nil {
			t.Fatal(err)
		}
		if err := appendLink(t, db, acct, first, acct.Add(third)); err != nil {
			t.Fatal(err)
		}

		// The device being removed cannot be the one removing itself.
		saved := *acct
		if err := appendLink(t, db, acct, third, acct.Remove(third)); err == nil {
			t.Fatal("a device removed itself")
		}
		*acct = saved

		old := acct.AIK
		rm := acct.Remove(third)
		if err := appendLink(t, db, acct, first, rm); err != nil {
			t.Fatal(err)
		}
		got, err := db.Account(ctx, acct.ID)
		if err != nil || string(got.AIK) != string(acct.AIKPublic()) || got.Epoch != 1 {
			t.Fatalf("after removal: %+v, %v", got, err)
		}
		bundle, err := db.RecoveryBundle(ctx, acct.ID)
		if err != nil || string(bundle) != string(chaintest.Bundle(rm)) {
			t.Fatalf("bundle %q, %v", bundle, err)
		}

		// A retry of the removal, signed by the AIK it handed over from,
		// succeeds without a second effect.
		if err := appendLink(t, db, acct, first, rm); err != nil {
			t.Fatalf("retry: %v", err)
		}
		if again, _ := db.Account(ctx, acct.ID); again.ChainSeq != got.ChainSeq || string(again.AIK) != string(got.AIK) {
			t.Fatalf("retry changed the head: %+v", again)
		}

		// The old AIK signs nothing more.
		stale := *acct
		stale.AIK = old
		if err := appendLink(t, db, acct, first, stale.Add(chaintest.NewDevice(t.Name()+ids.New().String()))); err == nil {
			t.Fatal("old AIK extended the chain")
		}

		// The new one does, and a bundle sent with a link that changes no
		// secret is refused rather than stored.
		add := acct.Add(chaintest.NewDevice(t.Name() + ids.New().String()))
		tok, err := session(t, db, acct, first)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.AppendLink(ctx, acct.ID, first.ID, tok, 2000, []byte("x"), nil, verifier(add)); !errors.Is(err, ErrConflict) {
			t.Fatalf("bundle with an add: %v", err)
		}
		if err := appendLink(t, db, acct, first, add); err != nil {
			t.Fatal(err)
		}
	})
}

func TestUniqueness(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		acct, first := newAccount(t, db, "one")

		// The same account id again.
		_, g := chaintest.NewAccount("other", chaintest.NewDevice(t.Name()+ids.New().String()))
		gl, _ := chain.VerifyGenesis(chaintest.ID("account/other"), g)
		gl.AccountID = acct.ID // as if signed for this id
		err := db.CreateAccount(ctx, NewAccount{Genesis: gl, RecoveryPublic: recoveryKey(), RecoveryBundle: []byte("b"), NowMs: 1})
		if !errors.Is(err, ErrAccountExists) {
			t.Fatalf("duplicate account: %v", err)
		}

		// A second account listing the first account's device: refused,
		// and nothing of the second account is left behind.
		label := t.Name() + ids.New().String()
		acct2, g2 := chaintest.NewAccount(label, first)
		gl2, err := chain.VerifyGenesis(acct2.ID, g2)
		if err != nil {
			t.Fatal(err)
		}
		err = db.CreateAccount(ctx, NewAccount{Genesis: gl2, RecoveryPublic: recoveryKey(), RecoveryBundle: []byte("b"), NowMs: 1})
		if !errors.Is(err, ErrConflict) {
			t.Fatalf("device reuse: %v", err)
		}
		if _, err := db.Account(ctx, acct2.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("half-created account left behind: %v", err)
		}
	})
}

func TestConcurrentAppendsOneWins(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		acct, first := newAccount(t, db, "race")
		const n = 8
		links := make([]*cloudv1.ChainLink, n)
		for i := range n {
			saved := *acct
			links[i] = acct.Add(chaintest.NewDevice(t.Name() + ids.New().String()))
			*acct = saved
		}
		tok, err := session(t, db, acct, first)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		errs := make([]error, n)
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[i] = db.AppendLink(context.Background(), acct.ID, first.ID, tok, 2000, nil, nil, verifier(links[i]))
			}()
		}
		wg.Wait()
		wins := 0
		for _, err := range errs {
			if err == nil {
				wins++
			}
		}
		if wins != 1 {
			t.Fatalf("%d appends won the same seq: %v", wins, errs)
		}
	})
}

func TestReplayAndCodes(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		acct, first := newAccount(t, db, "replay")
		nonce := sha256.Sum256(ids.New().Bytes())
		mk := func() error { return db.CreateSession(ctx, newSession(acct, first, nonce[:])) }
		if err := mk(); err != nil {
			t.Fatal(err)
		}
		if err := mk(); !errors.Is(err, ErrReplay) {
			t.Fatalf("replayed nonce: %v", err)
		}
		// A challenge whose deadline passed while the request waited is
		// refused under the lock, even if its spent row were gone.
		late := sha256.Sum256(ids.New().Bytes())
		s := newSession(acct, first, late[:])
		s.Now = func() int64 { return 5001 }
		if err := db.CreateSession(ctx, s); !errors.Is(err, ErrExpired) {
			t.Fatalf("late challenge: %v", err)
		}

		// An append whose session ended while it waited is refused.
		tok, err := session(t, db, acct, first)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.DeleteSession(ctx, tok); err != nil {
			t.Fatal(err)
		}
		if _, err := db.AppendLink(ctx, acct.ID, first.ID, tok, 2000, nil, nil, verifier(acct.Rotate())); !errors.Is(err, ErrSessionGone) {
			t.Fatalf("append after logout: %v", err)
		}
		tok, _ = session(t, db, acct, first)
		if _, err := db.AppendLink(ctx, acct.ID, first.ID, tok, 4000, nil, nil, verifier(acct.Rotate())); !errors.Is(err, ErrSessionGone) {
			t.Fatalf("append with expired session: %v", err)
		}

		code := sha256.Sum256(ids.New().Bytes())
		if err := db.CreateRegistrationCode(ctx, code[:], 1, 10_000); err != nil {
			t.Fatal(err)
		}
		create := func() error {
			label := t.Name() + ids.New().String()
			acct, g := chaintest.NewAccount(label, chaintest.NewDevice(label))
			gl, _ := chain.VerifyGenesis(acct.ID, g)
			return db.CreateAccount(ctx, NewAccount{Genesis: gl, RecoveryPublic: recoveryKey(),
				RecoveryBundle: []byte("b"), CodeHash: code[:], NowMs: 100})
		}
		if err := create(); err != nil {
			t.Fatal(err)
		}
		if err := create(); !errors.Is(err, ErrBadCode) {
			t.Fatalf("code reused: %v", err)
		}

		ns, nc, err := db.DeleteExpired(ctx, 1<<50)
		if err != nil || ns < 1 || nc < 1 {
			t.Fatalf("expired: %d %d %v", ns, nc, err)
		}
	})
}

func TestSecretStable(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		a, err := db.Secret(context.Background(), "test-secret")
		if err != nil || len(a) != SecretSize {
			t.Fatal(err)
		}
		b, _ := db.Secret(context.Background(), "test-secret")
		if string(a) != string(b) {
			t.Fatal("secret changed")
		}
	})
}

func TestMigrationsReopenAndTooNew(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := OpenSQLite(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	db, err = OpenSQLite(ctx, dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	// Pretend a newer server migrated this database.
	sb := db.b.(*sqliteBackend)
	if err := sb.q().recordMigration(ctx, 99, 1); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := OpenSQLite(ctx, dir); !errors.Is(err, ErrTooNew) {
		t.Fatalf("opened a newer database: %v", err)
	}
}

// A command run beside the server leaves an older database as it is: the
// server would not start again on one upgraded under it.
func TestKeepSchema(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	db, err := OpenSQLite(ctx, dir, KeepSchema)
	if err != nil {
		t.Fatalf("an empty database: %v", err)
	}
	latest, err := db.b.q().schemaVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.b.(*sqliteBackend).db.Exec("DELETE FROM schema_migrations WHERE version = ?", latest); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := OpenSQLite(ctx, dir, KeepSchema); !errors.Is(err, ErrTooOld) {
		t.Fatalf("opened an older database: %v", err)
	}
}

// Migration 2 back-fills the AIK history of accounts created before it, so
// they keep working: their genesis AIK is in force from seq 0.
func TestAccountKeysBackfill(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := OpenSQLite(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	acct, _ := newAccount(t, db, "backfill")
	// Put the database back to version 1, as an older server left it.
	// Migration 3 replaces its own tables, so it runs again cleanly; the
	// column migration 4 adds and what migrations 5 to 8 add go too, and the
	// placeholder tables migration 8 drops come back.
	if err := db.b.q().execMigration(ctx, `
		DROP TABLE mail; DROP TABLE mail_bodies; DROP TABLE mail_queues;
		DROP TABLE mls_group_members; DROP TABLE mls_groups; DROP TABLE mls_key_packages;
		DROP TABLE sent_letters; DROP TABLE friendships; DROP TABLE friend_requests;
		DROP TABLE usernames; DROP TABLE account_cards;
		DROP INDEX invites_inviter; DROP INDEX blocks_blocked;
		CREATE TABLE friend_exchanges (id BLOB); CREATE TABLE friendships (id BLOB);
		CREATE TABLE mls_key_packages (id BLOB); CREATE TABLE mls_groups (id BLOB);
		CREATE TABLE mls_commits (id BLOB); CREATE TABLE mls_group_members (id BLOB);
		CREATE TABLE mls_messages (id BLOB); CREATE TABLE mls_queue (id BLOB);`); err != nil {
		t.Fatal(err)
	}
	if err := db.b.q().execMigration(ctx, "DROP TABLE key_updates; DROP TABLE account_keys; ALTER TABLE accounts DROP COLUMN sync_bytes; DROP TABLE snapshot_parts; DROP TABLE snapshot_heads; DROP TABLE recovery_grants; DROP INDEX accounts_recovery_public; DELETE FROM schema_migrations WHERE version >= 2;"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	db, err = OpenSQLite(ctx, dir)
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	defer db.Close()
	aik, err := db.b.q().getSignerAIK(ctx, acct.ID[:], 0)
	if err != nil || string(aik) != string(acct.AIKPublic()) {
		t.Fatalf("back-filled aik %x, %v", aik, err)
	}
}

func TestForeignKeysOn(t *testing.T) {
	db, err := OpenSQLite(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// A session for a device that does not exist must be refused by the
	// composite foreign key on every connection.
	err = db.b.q().insertSession(context.Background(), make([]byte, 32), make([]byte, 16), make([]byte, 16), 1, 2)
	if err == nil {
		t.Fatal("foreign keys are not enforced")
	}
}

var (
	queryName = regexp.MustCompile(`(?m)^-- name: (\w+)`)
	tableName = regexp.MustCompile(`(?m)^CREATE TABLE (?:IF NOT EXISTS )?(\w+)`)
	columnDef = regexp.MustCompile(`(?m)^    (\w+)\s+(?:BLOB|BYTEA|INTEGER|BIGINT|TEXT)\b`)
)

func readFile(t *testing.T, fs interface{ ReadFile(string) ([]byte, error) }, name string) string {
	t.Helper()
	b, err := fs.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestDialectParity checks the two dialects declare the same queries,
// tables and columns.
func TestDialectParity(t *testing.T) {
	// PostgreSQL takes a push's ops in one statement, because it may be a
	// network away; SQLite's file is local and it takes them one by one.
	pushOps := map[string]string{"InsertOp": "InsertOps", "GetOp": "SameOps"}
	names := func(path string) []string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, m := range queryName.FindAllStringSubmatch(string(b), -1) {
			// PostgreSQL only, documented: SQLite needs no lock, and its size is its file's.
			if m[1] != "MigrationLock" && m[1] != "AdminDatabaseBytes" {
				out = append(out, cmp.Or(pushOps[m[1]], m[1]))
			}
		}
		sort.Strings(out)
		return out
	}
	if a, b := names("sqlite/queries.sql"), names("postgres/queries.sql"); !slices.Equal(a, b) {
		t.Fatalf("query names differ:\nsqlite   %v\npostgres %v", a, b)
	}
	entries, err := migrations.SQLite.ReadDir("sqlite")
	if err != nil {
		t.Fatal(err)
	}
	if pg, err := migrations.Postgres.ReadDir("postgres"); err != nil || len(pg) != len(entries) {
		t.Fatalf("migration files differ: %d sqlite, %d postgres (%v)", len(entries), len(pg), err)
	}
	for _, e := range entries {
		f := e.Name()
		s := readFile(t, migrations.SQLite, "sqlite/"+f)
		p := readFile(t, migrations.Postgres, "postgres/"+f)
		ts, tp := tableName.FindAllStringSubmatch(s, -1), tableName.FindAllStringSubmatch(p, -1)
		cs, cp := columnDef.FindAllStringSubmatch(s, -1), columnDef.FindAllStringSubmatch(p, -1)
		flat := func(m [][]string) []string {
			var out []string
			for _, x := range m {
				out = append(out, x[1])
			}
			return out
		}
		if !slices.Equal(flat(ts), flat(tp)) {
			t.Errorf("%s: tables differ:\n%v\n%v", f, flat(ts), flat(tp))
		}
		if !slices.Equal(flat(cs), flat(cp)) {
			t.Errorf("%s: columns differ:\n%v\n%v", f, flat(cs), flat(cp))
		}
	}
}
