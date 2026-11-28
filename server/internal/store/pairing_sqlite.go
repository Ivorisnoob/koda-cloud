// Pairing mailbox queries for SQLite; see pairing.go.

package store

import (
	"context"

	"github.com/Ivorisnoob/koda-cloud/server/internal/store/sqlite/sqlitedb"
)

func (s sqliteQueries) insertMailbox(ctx context.Context, id, codeHash, token1Hash []byte, createdMs, expiresMs int64) error {
	return s.q.InsertMailbox(ctx, sqlitedb.InsertMailboxParams{ID: id, CodeHash: codeHash, Token1Hash: token1Hash, CreatedMs: createdMs, ExpiresMs: expiresMs})
}

func (s sqliteQueries) getMailbox(ctx context.Context, id []byte, nowMs int64) (mailboxRow, error) {
	r, err := s.q.GetMailbox(ctx, sqlitedb.GetMailboxParams{ID: id, NowMs: nowMs})
	if err != nil {
		return mailboxRow{}, notFound(err)
	}
	return mailboxRow(r), nil
}

func (s sqliteQueries) lockMailbox(ctx context.Context, id []byte, nowMs int64) (mailboxRow, error) {
	r, err := s.q.LockMailbox(ctx, sqlitedb.LockMailboxParams{ID: id, NowMs: nowMs})
	if err != nil {
		return mailboxRow{}, notFound(err)
	}
	return mailboxRow(r), nil
}

func (s sqliteQueries) getMailboxByCode(ctx context.Context, codeHash []byte, nowMs int64) ([]byte, error) {
	v, err := s.q.GetMailboxByCode(ctx, sqlitedb.GetMailboxByCodeParams{CodeHash: codeHash, NowMs: nowMs})
	return v, notFound(err)
}

func (s sqliteQueries) setMailboxPeer(ctx context.Context, id, token2Hash []byte, nowMs int64) (int64, error) {
	return s.q.SetMailboxPeer(ctx, sqlitedb.SetMailboxPeerParams{Token2Hash: token2Hash, ID: id, NowMs: nowMs})
}

func (s sqliteQueries) addMailboxMessage(ctx context.Context, id []byte, oldMessages, size int64) (int64, error) {
	return s.q.AddMailboxMessage(ctx, sqlitedb.AddMailboxMessageParams{Size: size, ID: id, OldMessages: oldMessages})
}

func (s sqliteQueries) insertMailboxMessage(ctx context.Context, mailboxID []byte, n int64, sender int, senderSeq int64, body []byte, createdMs int64) error {
	return s.q.InsertMailboxMessage(ctx, sqlitedb.InsertMailboxMessageParams{
		MailboxID: mailboxID, N: n, Sender: int64(sender), SenderSeq: senderSeq, Body: body, CreatedMs: createdMs,
	})
}

func (s sqliteQueries) countSenderMessages(ctx context.Context, mailboxID []byte, sender int) (int64, error) {
	return s.q.CountSenderMessages(ctx, sqlitedb.CountSenderMessagesParams{MailboxID: mailboxID, Sender: int64(sender)})
}

func (s sqliteQueries) getSenderMessage(ctx context.Context, mailboxID []byte, sender int, senderSeq int64) (peerMessageRow, error) {
	r, err := s.q.GetSenderMessage(ctx, sqlitedb.GetSenderMessageParams{MailboxID: mailboxID, Sender: int64(sender), SenderSeq: senderSeq})
	if err != nil {
		return peerMessageRow{}, notFound(err)
	}
	return peerMessageRow(r), nil
}

func (s sqliteQueries) listPeerMessages(ctx context.Context, mailboxID []byte, sender int, afterN int64) ([]peerMessageRow, error) {
	rows, err := s.q.ListPeerMessages(ctx, sqlitedb.ListPeerMessagesParams{MailboxID: mailboxID, Sender: int64(sender), AfterN: afterN})
	if err != nil {
		return nil, err
	}
	out := make([]peerMessageRow, len(rows))
	for i, r := range rows {
		out[i] = peerMessageRow(r)
	}
	return out, nil
}

func (s sqliteQueries) deleteMailbox(ctx context.Context, id []byte) (int64, error) {
	return s.q.DeleteMailbox(ctx, id)
}

func (s sqliteQueries) deleteExpiredMailboxes(ctx context.Context, nowMs int64) (int64, error) {
	return s.q.DeleteExpiredMailboxes(ctx, nowMs)
}
