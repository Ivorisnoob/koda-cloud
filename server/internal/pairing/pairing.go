// Package pairing runs pairing mailboxes (spec/v1/pairing.md): short-lived,
// two-participant relays between a new device and one already on the
// account.
//
// The server only relays. Message bodies are opaque; the devices seal and
// authenticate them with a pairing key derived from a secret the server
// never sees (security.md section 5). What the server guarantees is the
// envelope: two participants at most, each holding its own token, a bounded
// number of bytes and messages, and a ten-minute life. What keeps an
// impostor out is the digits the person compares, not the mailbox.
package pairing

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"sync"
	"time"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/auth"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
)

// Limits of one mailbox (protocol.md section 7).
const (
	Life        = 10 * time.Minute
	MaxMessages = 16
	// MaxMessage fits the sealed account bundle, which is as large as a
	// wrapped recovery bundle (64 KB), plus the tags and hashes beside it.
	MaxMessage = 68 << 10
	// MaxBytes is every message of both participants together.
	MaxBytes = 72 << 10
	// CodeSize is the length of a mailbox code: 40 random bits.
	CodeSize = 8
	// MaxWait is how long a read waits for a message before answering
	// with none. Below the server's handler deadline and write timeout.
	MaxWait = 20 * time.Second
)

// pollInterval is how often a waiting read re-checks the database, for
// messages posted through another server sharing it. Messages posted to
// this server wake the reader at once.
const pollInterval = time.Second

// codeAttempts bounds the retries when a fresh id or code clashes.
const codeAttempts = 4

var codeEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// Service runs the mailboxes.
type Service struct {
	db      *store.DB
	now     func() time.Time
	wake    notifier
	maxWait time.Duration
}

// New returns a service. now may be nil.
func New(db *store.DB, now func() time.Time) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{db: db, now: now, wake: notifier{m: map[ids.ID]*waitEntry{}}, maxWait: MaxWait}
}

// SetMaxWait changes the read wait, for tests.
func (s *Service) SetMaxWait(d time.Duration) { s.maxWait = d }

// Opened is a new mailbox, as its opener learns it.
type Opened struct {
	ID      ids.ID
	Token   string
	Code    string
	Expires time.Time
}

// Joined is a mailbox as its second participant learns it.
type Joined struct {
	ID      ids.ID
	Token   string
	Expires time.Time
}

func notFound(reason string) error { return apierr.New(apierr.NotFound, reason) }

// mapErr turns store errors into API errors. Every way of not being a
// participant of an open mailbox is not_found, so nothing tells a stranger
// whether a mailbox exists.
func mapErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrNotFound):
		return notFound("mailbox")
	case errors.Is(err, store.ErrMailboxFull):
		return notFound("mailbox has its second participant")
	case errors.Is(err, store.ErrSequence):
		return apierr.New(apierr.SequenceConflict, "mailbox seq")
	case errors.Is(err, store.ErrMailboxSpace):
		return apierr.New(apierr.TooLarge, "mailbox full")
	case errors.Is(err, store.ErrConflict):
		return apierr.New(apierr.SequenceConflict, "mailbox race")
	}
	return err
}

// codeHash is how a code is stored.
func codeHash(code string) []byte {
	h := sha256.Sum256([]byte(code))
	return h[:]
}

// ValidCode reports whether s has the form of a mailbox code.
func ValidCode(s string) bool {
	if len(s) != CodeSize {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '2' && c <= '7') {
			return false
		}
	}
	return true
}

// Open creates a mailbox with the caller as its first participant.
func (s *Service) Open(ctx context.Context) (Opened, error) {
	now := s.now()
	expires := now.Add(Life)
	for range codeAttempts {
		var raw [CodeSize * 5 / 8]byte
		rand.Read(raw[:])
		code := codeEncoding.EncodeToString(raw[:])
		id := ids.New()
		token, tokenHash := auth.NewToken()
		err := s.db.CreateMailbox(ctx, id, codeHash(code), tokenHash, now.UnixMilli(), expires.UnixMilli())
		if errors.Is(err, store.ErrConflict) {
			continue // another open mailbox has this code
		}
		if err != nil {
			return Opened{}, err
		}
		return Opened{ID: id, Token: token, Code: code, Expires: expires}, nil
	}
	return Opened{}, errors.New("pairing: no free mailbox code")
}

// JoinByCode joins the open mailbox with this code, as Join does.
func (s *Service) JoinByCode(ctx context.Context, code, token string) (Joined, error) {
	id, err := s.db.MailboxByCode(ctx, codeHash(code), s.now().UnixMilli())
	if err != nil {
		return Joined{}, mapErr(err)
	}
	return s.Join(ctx, id, token)
}

// Join joins an open mailbox as its second participant with the token the
// joiner chose. Joining again with the same token is a retry and succeeds;
// any other join to a mailbox that has its second participant is
// not_found, and the mailbox carries on.
func (s *Service) Join(ctx context.Context, id ids.ID, token string) (Joined, error) {
	tokenHash, ok := auth.ParseBearer("Bearer " + token)
	if !ok {
		return Joined{}, apierr.New(apierr.Malformed, "participant token")
	}
	now := s.now()
	if err := s.db.JoinMailbox(ctx, id, tokenHash, now.UnixMilli()); err != nil {
		return Joined{}, mapErr(err)
	}
	s.wake.notify(id)
	mb, err := s.db.MailboxMessages(ctx, id, tokenHash, 0, now.UnixMilli())
	if err != nil {
		return Joined{}, mapErr(err)
	}
	return Joined{ID: id, Token: token, Expires: time.UnixMilli(mb.ExpiresMs)}, nil
}

// Post appends the participant's message number seq.
func (s *Service) Post(ctx context.Context, id ids.ID, tokenHash []byte, seq uint32, body []byte) (int, error) {
	if seq < 1 || seq > MaxMessages {
		return 0, apierr.New(apierr.SequenceConflict, "seq range")
	}
	if len(body) == 0 || len(body) > MaxMessage {
		return 0, apierr.New(apierr.Malformed, "body size")
	}
	n, err := s.db.PostMailboxMessage(ctx, store.NewMailboxMessage{
		Mailbox: id, TokenHash: tokenHash, Seq: int(seq), Body: body,
		MaxMessages: MaxMessages, MaxBytes: MaxBytes, NowMs: s.now().UnixMilli(),
	})
	if err != nil {
		return 0, mapErr(err)
	}
	s.wake.notify(id)
	return n, nil
}

// Messages returns the other participant's messages numbered above after,
// waiting up to the service's wait for one when there are none yet. It also
// returns at once when the peer has just joined, so an opener waiting for
// a second device learns of it without waiting for a message.
func (s *Service) Messages(ctx context.Context, id ids.ID, tokenHash []byte, after uint32) (store.MailboxView, error) {
	deadline := time.NewTimer(s.maxWait)
	defer deadline.Stop()
	joined := false
	for first := true; ; first = false {
		ch, release := s.wake.wait(id)
		v, err := s.db.MailboxMessages(ctx, id, tokenHash, int(after), s.now().UnixMilli())
		if err != nil {
			release()
			return store.MailboxView{}, mapErr(err)
		}
		if first {
			joined = v.PeerJoined
		}
		if len(v.Messages) > 0 || v.PeerJoined != joined {
			release()
			return v, nil
		}
		poll := time.NewTimer(pollInterval)
		select {
		case <-ch:
		case <-poll.C:
		case <-deadline.C:
			poll.Stop()
			release()
			return v, nil
		case <-ctx.Done():
			poll.Stop()
			release()
			return v, nil
		}
		poll.Stop()
		release()
	}
}

// Close destroys the mailbox on a participant's request.
func (s *Service) Close(ctx context.Context, id ids.ID, tokenHash []byte) error {
	if err := s.db.DeleteMailbox(ctx, id, tokenHash, s.now().UnixMilli()); err != nil {
		return mapErr(err)
	}
	s.wake.notify(id)
	return nil
}

// notifier wakes the readers waiting on a mailbox. It holds an entry only
// while someone waits, so its size is bounded by the open requests.
type notifier struct {
	mu sync.Mutex
	m  map[ids.ID]*waitEntry
}

type waitEntry struct {
	ch      chan struct{}
	waiters int
}

func (n *notifier) wait(id ids.ID) (<-chan struct{}, func()) {
	n.mu.Lock()
	defer n.mu.Unlock()
	e := n.m[id]
	if e == nil {
		e = &waitEntry{ch: make(chan struct{})}
		n.m[id] = e
	}
	e.waiters++
	ch := e.ch
	return ch, func() {
		n.mu.Lock()
		defer n.mu.Unlock()
		e.waiters--
		if e.waiters == 0 && n.m[id] == e {
			delete(n.m, id)
		}
	}
}

func (n *notifier) notify(id ids.ID) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if e := n.m[id]; e != nil {
		close(e.ch)
		e.ch = make(chan struct{})
	}
}
