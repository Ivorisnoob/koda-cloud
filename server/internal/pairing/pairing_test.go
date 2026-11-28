package pairing

import (
	"context"
	"encoding/base64"
	"sync"
	"testing"
	"time"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/auth"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newService(t *testing.T) (*Service, *clock) {
	t.Helper()
	db, err := store.OpenSQLite(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	c := &clock{t: time.UnixMilli(1_800_000_000_000)}
	s := New(db, c.now)
	s.SetMaxWait(200 * time.Millisecond)
	return s, c
}

// tok is a fresh participant token, as a joiner chooses one.
func tok() string {
	t, _ := auth.NewToken()
	return t
}

func hashOf(t *testing.T, token string) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != 32 {
		t.Fatalf("token %q: %v", token, err)
	}
	return auth.HashToken(raw)
}

func wantCode(t *testing.T, err error, code apierr.Code) {
	t.Helper()
	if apierr.CodeOf(err) != code {
		t.Fatalf("got %v, want %s", err, code)
	}
}

func TestOpenGivesCodeAndToken(t *testing.T) {
	s, c := newService(t)
	o, err := s.Open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !ValidCode(o.Code) || len(o.Token) != 43 || o.ID.IsZero() {
		t.Fatalf("opened %+v", o)
	}
	if !o.Expires.Equal(c.now().Add(Life)) {
		t.Fatalf("expires %v", o.Expires)
	}
	for _, bad := range []string{"", "abcdefg", "abcdefghi", "ABCDEFGH", "abcdefg1", "abcdefg8", "abcd efg"} {
		if ValidCode(bad) {
			t.Errorf("ValidCode(%q)", bad)
		}
	}
}

// The numeric flow's message order, end to end through the service.
func TestExchange(t *testing.T) {
	ctx := context.Background()
	s, _ := newService(t)
	o, _ := s.Open(ctx)
	n := hashOf(t, o.Token)
	if _, err := s.Post(ctx, o.ID, n, 1, []byte("commitment")); err != nil {
		t.Fatal(err)
	}
	j, err := s.JoinByCode(ctx, o.Code, tok())
	if err != nil || j.ID != o.ID || !j.Expires.Equal(o.Expires) {
		t.Fatalf("join: %+v %v", j, err)
	}
	e := hashOf(t, j.Token)
	v, err := s.Messages(ctx, o.ID, e, 0)
	if err != nil || len(v.Messages) != 1 || string(v.Messages[0].Body) != "commitment" || !v.PeerJoined {
		t.Fatalf("joiner reads: %+v %v", v, err)
	}
	if k, err := s.Post(ctx, o.ID, e, 1, []byte("e_E and A")); err != nil || k != 2 {
		t.Fatalf("joiner post: %d %v", k, err)
	}
	if k, err := s.Post(ctx, o.ID, n, 2, []byte("M_N")); err != nil || k != 3 {
		t.Fatalf("reveal: %d %v", k, err)
	}
	v, _ = s.Messages(ctx, o.ID, n, 0)
	if len(v.Messages) != 1 || v.Messages[0].N != 2 {
		t.Fatalf("opener reads: %+v", v)
	}
	if err := s.Close(ctx, o.ID, n); err != nil {
		t.Fatal(err)
	}
	_, err = s.Messages(ctx, o.ID, e, 0)
	wantCode(t, err, apierr.NotFound)
}

func TestPostRules(t *testing.T) {
	ctx := context.Background()
	s, _ := newService(t)
	o, _ := s.Open(ctx)
	n := hashOf(t, o.Token)
	_, err := s.Post(ctx, o.ID, n, 0, []byte("x"))
	wantCode(t, err, apierr.SequenceConflict)
	_, err = s.Post(ctx, o.ID, n, 2, []byte("x"))
	wantCode(t, err, apierr.SequenceConflict)
	_, err = s.Post(ctx, o.ID, n, 1, nil)
	wantCode(t, err, apierr.Malformed)
	_, err = s.Post(ctx, o.ID, n, 1, make([]byte, MaxMessage+1))
	wantCode(t, err, apierr.Malformed)
	_, err = s.Post(ctx, o.ID, auth.HashToken([]byte("stranger")), 1, []byte("x"))
	wantCode(t, err, apierr.NotFound)
	if _, err := s.Post(ctx, o.ID, n, 1, make([]byte, MaxMessage)); err != nil {
		t.Fatal(err)
	}
	_, err = s.Post(ctx, o.ID, n, 2, make([]byte, MaxBytes-MaxMessage+1))
	wantCode(t, err, apierr.TooLarge)
}

func TestJoinRetryAndThird(t *testing.T) {
	ctx := context.Background()
	s, _ := newService(t)
	o, _ := s.Open(ctx)
	mine := tok()
	j, err := s.Join(ctx, o.ID, mine)
	if err != nil || j.Token != mine {
		t.Fatalf("join: %+v %v", j, err)
	}
	// The answer was lost: the same token joins again.
	if _, err := s.JoinByCode(ctx, o.Code, mine); err != nil {
		t.Fatalf("retry: %v", err)
	}
	// Anyone else is refused, and the pairing carries on.
	_, err = s.JoinByCode(ctx, o.Code, tok())
	wantCode(t, err, apierr.NotFound)
	if _, err := s.Messages(ctx, o.ID, hashOf(t, o.Token), 0); err != nil {
		t.Fatalf("mailbox after a third join: %v", err)
	}
	_, err = s.JoinByCode(ctx, "aaaaaaaa", tok())
	wantCode(t, err, apierr.NotFound)
	for _, bad := range []string{"", "short", o.Token + "x"} {
		_, err = s.Join(ctx, o.ID, bad)
		wantCode(t, err, apierr.Malformed)
	}
}

func TestExpiry(t *testing.T) {
	ctx := context.Background()
	s, c := newService(t)
	o, _ := s.Open(ctx)
	c.add(Life)
	_, err := s.JoinByCode(ctx, o.Code, tok())
	wantCode(t, err, apierr.NotFound)
	_, err = s.Join(ctx, o.ID, tok())
	wantCode(t, err, apierr.NotFound)
	_, err = s.Post(ctx, o.ID, hashOf(t, o.Token), 1, []byte("x"))
	wantCode(t, err, apierr.NotFound)
}

// A waiting read wakes when the other side posts, and when a peer joins.
func TestMessagesWaits(t *testing.T) {
	ctx := context.Background()
	s, _ := newService(t)
	s.SetMaxWait(10 * time.Second)
	o, _ := s.Open(ctx)
	n := hashOf(t, o.Token)

	start := time.Now()
	joined := make(chan Joined, 1)
	go func() {
		time.Sleep(50 * time.Millisecond)
		j, _ := s.Join(ctx, o.ID, tok())
		joined <- j
	}()
	v, err := s.Messages(ctx, o.ID, n, 0)
	if err != nil || !v.PeerJoined || len(v.Messages) != 0 {
		t.Fatalf("join wake: %+v %v", v, err)
	}
	j := <-joined
	e := hashOf(t, j.Token)

	go func() {
		time.Sleep(50 * time.Millisecond)
		s.Post(ctx, o.ID, e, 1, []byte("hello"))
	}()
	v, err = s.Messages(ctx, o.ID, n, 0)
	if err != nil || len(v.Messages) != 1 || string(v.Messages[0].Body) != "hello" {
		t.Fatalf("post wake: %+v %v", v, err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("reads waited for the poll deadline, not the wake-up")
	}

	// Nothing new: the read answers empty at the wait's end.
	s.SetMaxWait(100 * time.Millisecond)
	v, err = s.Messages(ctx, o.ID, n, 1)
	if err != nil || len(v.Messages) != 0 {
		t.Fatalf("empty wait: %+v %v", v, err)
	}

	// Closing the mailbox ends a waiting read with not_found.
	s.SetMaxWait(10 * time.Second)
	go func() {
		time.Sleep(50 * time.Millisecond)
		s.Close(ctx, o.ID, e)
	}()
	_, err = s.Messages(ctx, o.ID, n, 1)
	wantCode(t, err, apierr.NotFound)
	if len(s.wake.m) != 0 {
		t.Fatalf("notifier kept %d entries", len(s.wake.m))
	}
}
