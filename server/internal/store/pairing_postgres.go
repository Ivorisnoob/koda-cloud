// Pairing mailbox queries for PostgreSQL; see pairing.go.

package store

import (
	"context"

	"github.com/Ivorisnoob/koda-cloud/server/internal/store/postgres/pgdb"
)

func (s pgQueries) insertMailbox(ctx context.Context, id, codeHash, token1Hash []byte, createdMs, expiresMs int64) error {
	return s.q.InsertMailbox(ctx, pgdb.InsertMailboxParams{ID: id, CodeHash: codeHash, Token1Hash: token1Hash, CreatedMs: createdMs, ExpiresMs: expiresMs})
}

func (s pgQueries) getMailbox(ctx context.Context, id []byte, nowMs int64) (mailboxRow, error) {
	r, err := s.q.GetMailbox(ctx, pgdb.GetMailboxParams{ID: id, NowMs: nowMs})
	if err != nil {
		return mailboxRow{}, pgNotFound(err)
	}
	return mailboxRow(r), nil
}

func (s pgQueries) lockMailbox(ctx context.Context, id []byte, nowMs int64) (mailboxRow, error) {
	r, err := s.q.LockMailbox(ctx, pgdb.LockMailboxParams{ID: id, NowMs: nowMs})
	if err != nil {
		return mailboxRow{}, pgNotFound(err)
	}
	return mailboxRow(r), nil
}

func (s pgQueries) getMailboxByCode(ctx context.Context, codeHash []byte, nowMs int64) ([]byte, error) {
	v, err := s.q.GetMailboxByCode(ctx, pgdb.GetMailboxByCodeParams{CodeHash: codeHash, NowMs: nowMs})
	return v, pgNotFound(err)
}

func (s pgQueries) setMailboxPeer(ctx context.Context, id, token2Hash []byte, nowMs int64) (int64, error) {
	return s.q.SetMailboxPeer(ctx, pgdb.SetMailboxPeerParams{Token2Hash: token2Hash, ID: id, NowMs: nowMs})
}

func (s pgQueries) addMailboxMessage(ctx context.Context, id []byte, oldMessages, size int64) (int64, error) {
	return s.q.AddMailboxMessage(ctx, pgdb.AddMailboxMessageParams{Size: size, ID: id, OldMessages: oldMessages})
}

func (s pgQueries) insertMailboxMessage(ctx context.Context, mailboxID []byte, n int64, sender int, senderSeq int64, body []byte, createdMs int64) error {
	return s.q.InsertMailboxMessage(ctx, pgdb.InsertMailboxMessageParams{
		MailboxID: mailboxID, N: n, Sender: int64(sender), SenderSeq: senderSeq, Body: body, CreatedMs: createdMs,
	})
}

func (s pgQueries) countSenderMessages(ctx context.Context, mailboxID []byte, sender int) (int64, error) {
	return s.q.CountSenderMessages(ctx, pgdb.CountSenderMessagesParams{MailboxID: mailboxID, Sender: int64(sender)})
}

func (s pgQueries) getSenderMessage(ctx context.Context, mailboxID []byte, sender int, senderSeq int64) (peerMessageRow, error) {
	r, err := s.q.GetSenderMessage(ctx, pgdb.GetSenderMessageParams{MailboxID: mailboxID, Sender: int64(sender), SenderSeq: senderSeq})
	if err != nil {
		return peerMessageRow{}, pgNotFound(err)
	}
	return peerMessageRow(r), nil
}

func (s pgQueries) listPeerMessages(ctx context.Context, mailboxID []byte, sender int, afterN int64) ([]peerMessageRow, error) {
	rows, err := s.q.ListPeerMessages(ctx, pgdb.ListPeerMessagesParams{MailboxID: mailboxID, Sender: int64(sender), AfterN: afterN})
	if err != nil {
		return nil, err
	}
	out := make([]peerMessageRow, len(rows))
	for i, r := range rows {
		out[i] = peerMessageRow(r)
	}
	return out, nil
}

func (s pgQueries) deleteMailbox(ctx context.Context, id []byte) (int64, error) {
	return s.q.DeleteMailbox(ctx, id)
}

func (s pgQueries) deleteExpiredMailboxes(ctx context.Context, nowMs int64) (int64, error) {
	return s.q.DeleteExpiredMailboxes(ctx, nowMs)
}
