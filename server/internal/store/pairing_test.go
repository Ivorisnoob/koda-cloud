package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"

	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
)

func hash32(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

func post(db *DB, id ids.ID, tok []byte, seq int, body string, now int64) (int, error) {
	return db.PostMailboxMessage(context.Background(), NewMailboxMessage{
		Mailbox: id, TokenHash: tok, Seq: seq, Body: []byte(body),
		MaxMessages: 16, MaxBytes: 73728, NowMs: now,
	})
}

func TestMailboxLifecycle(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		id := ids.New()
		code := hash32("code-" + id.String())
		t1, t2 := hash32("t1"+id.String()), hash32("t2"+id.String())
		const now, exp = 1_000, 601_000
		if err := db.CreateMailbox(ctx, id, code, t1, now, exp); err != nil {
			t.Fatal(err)
		}
		// The same code cannot open a second mailbox while the first is open.
		if err := db.CreateMailbox(ctx, ids.New(), code, t2, now, exp); !errors.Is(err, ErrConflict) {
			t.Fatalf("duplicate code: %v", err)
		}
		got, err := db.MailboxByCode(ctx, code, now)
		if err != nil || got != id {
			t.Fatalf("by code: %v %v", got, err)
		}

		// The opener posts before anyone joins; the joiner sees it.
		if n, err := post(db, id, t1, 1, "m_n", now); err != nil || n != 1 {
			t.Fatalf("post 1: %d %v", n, err)
		}
		v, err := db.MailboxMessages(ctx, id, t1, 0, now)
		if err != nil || v.PeerJoined || len(v.Messages) != 0 || v.ExpiresMs != exp {
			t.Fatalf("opener view: %+v %v", v, err)
		}
		if _, err := db.MailboxMessages(ctx, id, t2, 0, now); !errors.Is(err, ErrNotFound) {
			t.Fatalf("not yet a participant: %v", err)
		}
		if err := db.JoinMailbox(ctx, id, t2, now); err != nil {
			t.Fatal(err)
		}
		v, err = db.MailboxMessages(ctx, id, t2, 0, now)
		if err != nil || !v.PeerJoined || len(v.Messages) != 1 || string(v.Messages[0].Body) != "m_n" || v.Messages[0].N != 1 {
			t.Fatalf("joiner view: %+v %v", v, err)
		}

		// Numbers count both participants; each has its own sequence.
		if n, err := post(db, id, t2, 1, "e_e", now); err != nil || n != 2 {
			t.Fatalf("joiner post: %d %v", n, err)
		}
		if n, err := post(db, id, t1, 2, "reveal", now); err != nil || n != 3 {
			t.Fatalf("opener post 2: %d %v", n, err)
		}
		// A retry returns the stored number; a different body at a used
		// seq, or a gap, is a conflict.
		if n, err := post(db, id, t1, 2, "reveal", now); err != nil || n != 3 {
			t.Fatalf("retry: %d %v", n, err)
		}
		if _, err := post(db, id, t1, 2, "other", now); !errors.Is(err, ErrSequence) {
			t.Fatalf("changed retry: %v", err)
		}
		if _, err := post(db, id, t1, 4, "gap", now); !errors.Is(err, ErrSequence) {
			t.Fatalf("gap: %v", err)
		}
		if _, err := post(db, id, hash32("stranger"), 1, "x", now); !errors.Is(err, ErrNotFound) {
			t.Fatalf("stranger post: %v", err)
		}
		v, _ = db.MailboxMessages(ctx, id, t2, 1, now)
		if len(v.Messages) != 1 || v.Messages[0].N != 3 {
			t.Fatalf("after 1: %+v", v)
		}
		v, _ = db.MailboxMessages(ctx, id, t1, 0, now)
		if len(v.Messages) != 1 || string(v.Messages[0].Body) != "e_e" {
			t.Fatalf("opener sees only the joiner: %+v", v)
		}

		// A stranger cannot close it; a participant can, and then it is gone.
		if err := db.DeleteMailbox(ctx, id, hash32("stranger"), now); !errors.Is(err, ErrNotFound) {
			t.Fatalf("stranger close: %v", err)
		}
		if err := db.DeleteMailbox(ctx, id, t2, now); err != nil {
			t.Fatal(err)
		}
		if _, err := db.MailboxMessages(ctx, id, t1, 0, now); !errors.Is(err, ErrNotFound) {
			t.Fatalf("after close: %v", err)
		}
		if _, err := db.MailboxByCode(ctx, code, now); !errors.Is(err, ErrNotFound) {
			t.Fatalf("code after close: %v", err)
		}
	})
}

func TestMailboxJoinRetryAndThird(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		id := ids.New()
		t1, t2 := hash32("t1"+id.String()), hash32("t2"+id.String())
		if err := db.CreateMailbox(ctx, id, hash32("c"+id.String()), t1, 0, 600_000); err != nil {
			t.Fatal(err)
		}
		// The opener's token cannot also be the joiner's.
		if err := db.JoinMailbox(ctx, id, t1, 1); !errors.Is(err, ErrMailboxFull) {
			t.Fatalf("join with the opener's token: %v", err)
		}
		if err := db.JoinMailbox(ctx, id, t2, 1); err != nil {
			t.Fatal(err)
		}
		// A retry with the same token succeeds; any other join is refused,
		// and the mailbox carries on.
		if err := db.JoinMailbox(ctx, id, t2, 2); err != nil {
			t.Fatalf("retried join: %v", err)
		}
		if err := db.JoinMailbox(ctx, id, hash32("t3"+id.String()), 2); !errors.Is(err, ErrMailboxFull) {
			t.Fatalf("third join: %v", err)
		}
		if v, err := db.MailboxMessages(ctx, id, t1, 0, 3); err != nil || !v.PeerJoined {
			t.Fatalf("mailbox after a third join: %+v %v", v, err)
		}
	})
}

func TestMailboxConcurrentJoinsOneWins(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		id := ids.New()
		if err := db.CreateMailbox(ctx, id, hash32("c"+id.String()), hash32("t1"+id.String()), 0, 600_000); err != nil {
			t.Fatal(err)
		}
		const n = 8
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs[i] = db.JoinMailbox(ctx, id, hash32(string(rune('a'+i))+id.String()), 1)
			}()
		}
		wg.Wait()
		ok := 0
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrMailboxFull), errors.Is(err, ErrNotFound):
			default:
				t.Fatalf("join: %v", err)
			}
		}
		if ok != 1 {
			t.Fatalf("%d joins succeeded, want 1", ok)
		}
	})
}

func TestMailboxBoundsAndExpiry(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *DB) {
		ctx := context.Background()
		id := ids.New()
		t1 := hash32("t1" + id.String())
		if err := db.CreateMailbox(ctx, id, hash32("c"+id.String()), t1, 0, 600_000); err != nil {
			t.Fatal(err)
		}
		big := bytes.Repeat([]byte{7}, 69632)
		post := func(seq int, body []byte) error {
			_, err := db.PostMailboxMessage(ctx, NewMailboxMessage{
				Mailbox: id, TokenHash: t1, Seq: seq, Body: body, MaxMessages: 16, MaxBytes: 73728, NowMs: 1,
			})
			return err
		}
		if err := post(1, big); err != nil {
			t.Fatal(err)
		}
		if err := post(2, big[:73728-69632+1]); !errors.Is(err, ErrMailboxSpace) {
			t.Fatalf("over the byte budget: %v", err)
		}
		for seq := 2; seq <= 16; seq++ {
			if err := post(seq, []byte{1}); err != nil {
				t.Fatalf("message %d: %v", seq, err)
			}
		}
		if err := post(17, []byte{1}); !errors.Is(err, ErrMailboxSpace) {
			t.Fatalf("seventeenth message: %v", err)
		}

		// Past its life a mailbox answers nothing, and the janitor removes it.
		if _, err := db.MailboxMessages(ctx, id, t1, 0, 600_000); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expired read: %v", err)
		}
		if err := db.JoinMailbox(ctx, id, hash32("t2"+id.String()), 600_000); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expired join: %v", err)
		}
		n, err := db.DeleteExpiredMailboxes(ctx, 600_000)
		if err != nil || n < 1 {
			t.Fatalf("janitor: %d %v", n, err)
		}
		if _, err := db.MailboxMessages(ctx, id, t1, 0, 1); !errors.Is(err, ErrNotFound) {
			t.Fatalf("after janitor: %v", err)
		}
	})
}
