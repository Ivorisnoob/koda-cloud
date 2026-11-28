package store

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"

	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
)

// Pairing mailbox errors.
var (
	// ErrMailboxFull: a mailbox already has its second participant, and
	// the join is not a retry of that participant's.
	ErrMailboxFull = errors.New("store: mailbox already has two participants")
	// ErrSequence: a message does not continue its sender's sequence.
	ErrSequence = errors.New("store: mailbox message out of sequence")
	// ErrMailboxSpace: the mailbox's message count or byte budget is spent.
	ErrMailboxSpace = errors.New("store: mailbox is full")
)

// Participant numbers: the device that opened the mailbox, and the one that
// joined it.
const (
	Opener = 1
	Joiner = 2
)

// MailboxMessage is a message as the other participant reads it.
type MailboxMessage struct {
	N    int
	Body []byte
}

// MailboxView is what a participant sees of a mailbox.
type MailboxView struct {
	Messages   []MailboxMessage
	PeerJoined bool
	ExpiresMs  int64
}

// NewMailboxMessage is a message being posted.
type NewMailboxMessage struct {
	Mailbox   ids.ID
	TokenHash []byte
	// Seq is the sender's own sequence number, from 1.
	Seq  int
	Body []byte
	// Bounds checked under the mailbox's lock.
	MaxMessages int
	MaxBytes    int
	NowMs       int64
}

type mailboxRow struct {
	ID         []byte
	Token1Hash []byte
	Token2Hash []byte
	Messages   int64
	BytesUsed  int64
	ExpiresMs  int64
}

type peerMessageRow struct {
	N    int64
	Body []byte
}

// participant returns which participant tokenHash belongs to, or 0. Both
// comparisons always run, in constant time.
func participant(m mailboxRow, tokenHash []byte) int {
	if len(tokenHash) != 32 {
		return 0
	}
	one := subtle.ConstantTimeCompare(m.Token1Hash, tokenHash)
	two := 0
	if m.Token2Hash != nil {
		two = subtle.ConstantTimeCompare(m.Token2Hash, tokenHash)
	}
	switch {
	case one == 1:
		return Opener
	case two == 1:
		return Joiner
	}
	return 0
}

// CreateMailbox stores a new mailbox. A clash of id or code is ErrConflict;
// the caller draws new ones.
func (d *DB) CreateMailbox(ctx context.Context, id ids.ID, codeHash, token1Hash []byte, createdMs, expiresMs int64) error {
	err := d.b.q().insertMailbox(ctx, id[:], codeHash, token1Hash, createdMs, expiresMs)
	if d.b.isUnique(err) {
		return ErrConflict
	}
	return err
}

// MailboxByCode finds an open mailbox by the hash of its code.
func (d *DB) MailboxByCode(ctx context.Context, codeHash []byte, nowMs int64) (ids.ID, error) {
	b, err := d.b.q().getMailboxByCode(ctx, codeHash, nowMs)
	if err != nil {
		return ids.ID{}, err
	}
	return ids.FromBytes(b)
}

// JoinMailbox makes token2Hash the second participant of an open mailbox.
// The joiner chooses its own token, so a join whose answer was lost is
// retried with the same one and succeeds again. A join with any other token
// to a mailbox that has its second participant is ErrMailboxFull, and the
// mailbox carries on: the digits the person compares, not the mailbox, are
// what keeps an impostor out (spec/v1/pairing.md).
func (d *DB) JoinMailbox(ctx context.Context, id ids.ID, token2Hash []byte, nowMs int64) error {
	return d.b.writeTx(ctx, func(q queries) error {
		m, err := q.lockMailbox(ctx, id[:], nowMs)
		if err != nil {
			return err
		}
		if m.Token2Hash != nil {
			if participant(m, token2Hash) == Joiner {
				return nil
			}
			return ErrMailboxFull
		}
		// The two participants must hold different tokens.
		if participant(m, token2Hash) == Opener {
			return ErrMailboxFull
		}
		n, err := q.setMailboxPeer(ctx, id[:], token2Hash, nowMs)
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrConflict
		}
		return nil
	})
}

// PostMailboxMessage appends a participant's message and returns its number
// in the mailbox. A retry of a message already stored (same sender, same
// sequence number, same body) returns the stored number and changes nothing.
func (d *DB) PostMailboxMessage(ctx context.Context, m NewMailboxMessage) (int, error) {
	var n int
	err := d.b.writeTx(ctx, func(q queries) error {
		mb, err := q.lockMailbox(ctx, m.Mailbox[:], m.NowMs)
		if err != nil {
			return err
		}
		sender := participant(mb, m.TokenHash)
		if sender == 0 {
			return ErrNotFound
		}
		sent, err := q.countSenderMessages(ctx, m.Mailbox[:], sender)
		if err != nil {
			return err
		}
		if m.Seq < 1 || int64(m.Seq) > sent+1 {
			return ErrSequence
		}
		if int64(m.Seq) <= sent {
			prev, err := q.getSenderMessage(ctx, m.Mailbox[:], sender, int64(m.Seq))
			if err != nil {
				return err
			}
			if !bytes.Equal(prev.Body, m.Body) {
				return ErrSequence
			}
			n = int(prev.N)
			return nil
		}
		if mb.Messages >= int64(m.MaxMessages) || mb.BytesUsed+int64(len(m.Body)) > int64(m.MaxBytes) {
			return ErrMailboxSpace
		}
		next := mb.Messages + 1
		if err := q.insertMailboxMessage(ctx, m.Mailbox[:], next, sender, int64(m.Seq), m.Body, m.NowMs); err != nil {
			if d.b.isUnique(err) {
				return ErrConflict
			}
			return err
		}
		rows, err := q.addMailboxMessage(ctx, m.Mailbox[:], mb.Messages, int64(len(m.Body)))
		if err != nil {
			return err
		}
		if rows != 1 {
			return ErrConflict
		}
		n = int(next)
		return nil
	})
	return n, err
}

// MailboxMessages returns the other participant's messages numbered above
// after.
func (d *DB) MailboxMessages(ctx context.Context, id ids.ID, tokenHash []byte, after int, nowMs int64) (MailboxView, error) {
	q := d.b.q()
	mb, err := q.getMailbox(ctx, id[:], nowMs)
	if err != nil {
		return MailboxView{}, err
	}
	who := participant(mb, tokenHash)
	if who == 0 {
		return MailboxView{}, ErrNotFound
	}
	peer := Joiner
	if who == Joiner {
		peer = Opener
	}
	rows, err := q.listPeerMessages(ctx, id[:], peer, int64(after))
	if err != nil {
		return MailboxView{}, err
	}
	v := MailboxView{PeerJoined: mb.Token2Hash != nil, ExpiresMs: mb.ExpiresMs}
	for _, r := range rows {
		v.Messages = append(v.Messages, MailboxMessage{N: int(r.N), Body: r.Body})
	}
	return v, nil
}

// DeleteMailbox destroys a mailbox on behalf of one of its participants.
func (d *DB) DeleteMailbox(ctx context.Context, id ids.ID, tokenHash []byte, nowMs int64) error {
	return d.b.writeTx(ctx, func(q queries) error {
		mb, err := q.lockMailbox(ctx, id[:], nowMs)
		if err != nil {
			return err
		}
		if participant(mb, tokenHash) == 0 {
			return ErrNotFound
		}
		_, err = q.deleteMailbox(ctx, id[:])
		return err
	})
}

// DeleteExpiredMailboxes removes mailboxes past their life, with their
// messages.
func (d *DB) DeleteExpiredMailboxes(ctx context.Context, nowMs int64) (int64, error) {
	return d.b.q().deleteExpiredMailboxes(ctx, nowMs)
}
