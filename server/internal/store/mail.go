// Mail (spec/v1/friends.md, "Mail"): what waits for one device, in the order
// the server took it. Numbers are given out under the queue's lock, so a
// device that sees one has seen every lower one.

package store

import (
	"context"
	"errors"
	"math"

	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
)

// Bounds of a device's mail.
const (
	MaxMailItems = 2000
	MaxMailBytes = 32 << 20

	mailPageItems = 200
	mailPageBytes = 1 << 20
)

// MailKind is what a piece of mail is, numbered as on the wire.
type MailKind int64

const (
	MailLetter       MailKind = 1
	MailWelcome      MailKind = 2
	MailCommit       MailKind = 3
	MailMessage      MailKind = 4
	MailGroupEnded   MailKind = 5
	MailMemberLeft   MailKind = 6
	MailOwnerChanged MailKind = 7
)

// Mail is one thing waiting for a device. Ids that do not apply are zero.
type Mail struct {
	N          uint64
	Kind       MailKind
	From       DeviceRef
	LetterID   ids.ID
	GroupID    ids.ID
	GroupKind  GroupKind
	Epoch      uint64
	Body       []byte
	ReceivedMs int64
}

type queueRow struct {
	LastN int64
	Items int64
	Bytes int64
}

type measureRow struct {
	Items int64
	Bytes int64
}

type mailSizeRow struct {
	N    int64
	Size int64
}

type mailRow struct {
	DeviceID      []byte
	N             int64
	Kind          int64
	FromAccountID []byte
	FromDeviceID  []byte
	LetterID      []byte
	GroupID       []byte
	GroupKind     int64
	Epoch         int64
	Slot          int64
	BodyID        []byte
	Size          int64
	ReceivedMs    int64
}

type storedMailRow struct {
	N             int64
	Kind          int64
	FromAccountID []byte
	FromDeviceID  []byte
	LetterID      []byte
	GroupID       []byte
	GroupKind     int64
	Epoch         int64
	ReceivedMs    int64
	Body          []byte
}

type oldMailRow struct {
	DeviceID []byte
	ToN      int64
}

type mailQueries interface {
	lockMailQueue(ctx context.Context, deviceID []byte) (queueRow, error)
	getMailQueue(ctx context.Context, deviceID []byte) (queueRow, error)
	deleteMailQueue(ctx context.Context, deviceID []byte) error
	setMailQueue(ctx context.Context, deviceID []byte, lastN, items, bytes int64) error
	insertMailBody(ctx context.Context, id, body []byte, createdMs int64) error
	insertMail(ctx context.Context, r mailRow) error
	measureMail(ctx context.Context, deviceID []byte) (measureRow, error)
	listMailSizes(ctx context.Context, deviceID []byte, afterN int64, maxRows int32) ([]mailSizeRow, error)
	listMail(ctx context.Context, deviceID []byte, afterN, toN int64) ([]storedMailRow, error)
	deleteMailBodiesUpTo(ctx context.Context, deviceID []byte, toN int64) error
	deleteMailUpTo(ctx context.Context, deviceID []byte, toN int64) error
	deleteMailSlot(ctx context.Context, deviceID, groupID, fromDeviceID []byte, slot int64) ([][]byte, error)
	deleteLettersFrom(ctx context.Context, deviceID, fromAccountID []byte) ([][]byte, error)
	deleteMailFrom(ctx context.Context, deviceID, fromAccountID []byte) ([][]byte, error)
	deleteUnusedMailBody(ctx context.Context, id []byte) error
	listDevicesWithMailFrom(ctx context.Context, fromAccountID []byte) ([][]byte, error)
	listOldMail(ctx context.Context, receivedMs int64, maxRows int32) ([]oldMailRow, error)
	insertSentLetter(ctx context.Context, accountID, letterID []byte, createdMs int64) (int64, error)
}

// mailBody is a body stored once for every device it is mailed to.
type mailBody struct {
	id   []byte
	data []byte
	used bool
}

// outbox is what a transaction does to one device's mail, in this order.
type outbox struct {
	account ids.ID
	// wipe drops the whole queue, for a device that is going.
	wipe bool
	// lettersFrom and allFrom drop what waits from an account.
	lettersFrom []ids.ID
	allFrom     []ids.ID
	add         []mailRow
}

func (t *txn) box(device ids.ID) *outbox {
	b := t.mail[device]
	if b == nil {
		b = &outbox{}
		t.mail[device] = b
	}
	return b
}

// body registers a body for mails to name. It is stored if one does.
func (t *txn) body(data []byte) *mailBody {
	b := &mailBody{id: ids.New().Bytes(), data: data}
	t.bodies = append(t.bodies, b)
	return b
}

// send adds one thing to a device's mail. A nil body makes it a notice.
func (t *txn) send(to DeviceRef, m Mail, slot int, b *mailBody) {
	if b == nil {
		b = &mailBody{}
	}
	b.used = true
	box := t.box(to.Device)
	box.account = to.Account
	box.add = append(box.add, mailRow{
		DeviceID: to.Device.Bytes(), Kind: int64(m.Kind),
		FromAccountID: optional(m.From.Account), FromDeviceID: optional(m.From.Device),
		LetterID: optional(m.LetterID), GroupID: optional(m.GroupID), GroupKind: int64(m.GroupKind),
		Epoch: int64(m.Epoch), Slot: int64(slot), BodyID: b.id, Size: int64(len(b.data)), ReceivedMs: t.nowMs,
	})
}

// flush writes the collected mail, taking the queues' locks in device order.
// It is the last thing a transaction locks for.
func (t *txn) flush(ctx context.Context) error {
	for _, b := range t.bodies {
		if !b.used {
			continue
		}
		if err := t.q.insertMailBody(ctx, b.id, b.data, t.nowMs); err != nil {
			return err
		}
	}
	devices := make([]ids.ID, 0, len(t.mail))
	for id := range t.mail {
		devices = append(devices, id)
	}
	for _, dev := range sorted(devices) {
		if err := t.flushDevice(ctx, dev, t.mail[dev]); err != nil {
			return err
		}
	}
	clear(t.mail)
	t.bodies = nil
	return nil
}

func (t *txn) flushDevice(ctx context.Context, dev ids.ID, box *outbox) error {
	if box.wipe {
		r, err := t.q.getMailQueue(ctx, dev[:])
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := t.q.deleteMailBodiesUpTo(ctx, dev[:], r.LastN); err != nil {
			return err
		}
		return t.q.deleteMailQueue(ctx, dev[:])
	}
	lock := t.q.lockMailQueue
	if len(box.add) == 0 {
		lock = t.q.getMailQueue // nothing to drop where there is no queue
	}
	r, err := lock(ctx, dev[:])
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	dropped := false
	drop := func(bodies [][]byte, err error) error {
		if err != nil {
			return err
		}
		for _, id := range bodies {
			dropped = true
			if id == nil {
				continue
			}
			if err := t.q.deleteUnusedMailBody(ctx, id); err != nil {
				return err
			}
		}
		return nil
	}
	for _, from := range box.lettersFrom {
		if err := drop(t.q.deleteLettersFrom(ctx, dev[:], from[:])); err != nil {
			return err
		}
	}
	for _, from := range box.allFrom {
		if err := drop(t.q.deleteMailFrom(ctx, dev[:], from[:])); err != nil {
			return err
		}
	}
	for _, m := range box.add {
		if m.Slot > 0 {
			if err := drop(t.q.deleteMailSlot(ctx, dev[:], m.GroupID, m.FromDeviceID, m.Slot)); err != nil {
				return err
			}
		}
		if r.LastN == math.MaxInt64 {
			return ErrConflict
		}
		r.LastN++
		m.N = r.LastN
		if err := t.q.insertMail(ctx, m); err != nil {
			return err
		}
		r.Items++
		r.Bytes += m.Size
	}
	if dropped || r.Items > MaxMailItems || r.Bytes > MaxMailBytes {
		if err := trimMail(ctx, t.q, dev, &r); err != nil {
			return err
		}
	}
	if err := t.q.setMailQueue(ctx, dev[:], r.LastN, r.Items, r.Bytes); err != nil {
		return err
	}
	if len(box.add) > 0 {
		t.change.Mail = append(t.change.Mail, DeviceRef{Account: box.account, Device: dev})
	}
	return nil
}

// trimMail counts a locked queue's mail again and deletes the oldest until
// it is within the bounds.
func trimMail(ctx context.Context, q queries, dev ids.ID, r *queueRow) error {
	m, err := q.measureMail(ctx, dev[:])
	if err != nil {
		return err
	}
	r.Items, r.Bytes = m.Items, m.Bytes
	upTo := int64(0)
	for r.Items > MaxMailItems || r.Bytes > MaxMailBytes {
		page, err := q.listMailSizes(ctx, dev[:], upTo, mailPageItems)
		if err != nil {
			return err
		}
		if len(page) == 0 {
			return ErrConflict // cannot be: the count came from these rows
		}
		for _, s := range page {
			if r.Items <= MaxMailItems && r.Bytes <= MaxMailBytes {
				break
			}
			upTo = s.N
			r.Items--
			r.Bytes -= s.Size
		}
	}
	if upTo == 0 {
		return nil
	}
	return deleteMail(ctx, q, dev, upTo)
}

// deleteMail deletes a locked queue's mail up to n, with the bodies nothing
// else waits for.
func deleteMail(ctx context.Context, q queries, dev ids.ID, n int64) error {
	if err := q.deleteMailBodiesUpTo(ctx, dev[:], n); err != nil {
		return err
	}
	return q.deleteMailUpTo(ctx, dev[:], n)
}

// Mail lists a device's mail after n, oldest first, a page at a time.
func (d *DB) Mail(ctx context.Context, device ids.ID, after uint64) (mail []Mail, more bool, err error) {
	if after >= math.MaxInt64 {
		return nil, false, nil
	}
	q := d.b.q()
	sizes, err := q.listMailSizes(ctx, device[:], int64(after), mailPageItems+1)
	if err != nil || len(sizes) == 0 {
		return nil, false, err
	}
	total, upTo := int64(0), int64(0)
	for i, s := range sizes {
		if i == mailPageItems || (i > 0 && total+s.Size > mailPageBytes) {
			more = true
			break
		}
		total += s.Size
		upTo = s.N
	}
	rows, err := q.listMail(ctx, device[:], int64(after), upTo)
	if err != nil {
		return nil, false, err
	}
	mail = make([]Mail, len(rows))
	for i, r := range rows {
		m := Mail{N: uint64(r.N), Kind: MailKind(r.Kind), GroupKind: GroupKind(r.GroupKind), Epoch: uint64(r.Epoch), Body: r.Body, ReceivedMs: r.ReceivedMs}
		if m.From.Account, err = toOptionalID(r.FromAccountID); err != nil {
			return nil, false, err
		}
		if m.From.Device, err = toOptionalID(r.FromDeviceID); err != nil {
			return nil, false, err
		}
		if m.LetterID, err = toOptionalID(r.LetterID); err != nil {
			return nil, false, err
		}
		if m.GroupID, err = toOptionalID(r.GroupID); err != nil {
			return nil, false, err
		}
		mail[i] = m
	}
	return mail, more, nil
}

// AckMail deletes a device's mail up to n.
func (d *DB) AckMail(ctx context.Context, device ids.ID, n uint64) error {
	return d.dropMail(ctx, device, int64(min(n, math.MaxInt64)))
}

func (d *DB) dropMail(ctx context.Context, device ids.ID, n int64) error {
	return d.b.writeTx(ctx, func(q queries) error {
		r, err := q.getMailQueue(ctx, device[:])
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := deleteMail(ctx, q, device, n); err != nil {
			return err
		}
		if err := trimMail(ctx, q, device, &r); err != nil {
			return err
		}
		return q.setMailQueue(ctx, device[:], r.LastN, r.Items, r.Bytes)
	})
}

// LetterCopy is a letter sealed to one device.
type LetterCopy struct {
	Device ids.ID
	Sealed []byte
}

// SendLetter mails a letter to devices of a friend and of the sender's own
// account. Every one must be active (ErrNotFound). A letter id the account
// sent before changes nothing.
func (d *DB) SendLetter(ctx context.Context, by Actor, letterID, to ids.ID, copies []LetterCopy) error {
	return d.actorTx(ctx, by, []ids.ID{to}, func(t *txn, _ map[ids.ID]Account) error {
		if _, err := t.q.getFriendship(ctx, by.Account[:], to[:]); err != nil {
			return err
		}
		n, err := t.q.insertSentLetter(ctx, by.Account[:], letterID[:], by.NowMs)
		if err != nil || n == 0 {
			return err
		}
		owner := map[ids.ID]ids.ID{}
		for _, acct := range []ids.ID{by.Account, to} {
			devs, err := t.activeDevices(ctx, acct)
			if err != nil {
				return err
			}
			for _, dev := range devs {
				owner[dev] = acct
			}
		}
		for _, c := range copies {
			acct, ok := owner[c.Device]
			if !ok {
				return ErrNotFound
			}
			t.send(DeviceRef{acct, c.Device}, Mail{Kind: MailLetter, From: DeviceRef{by.Account, by.Device}, LetterID: letterID}, 0, t.body(c.Sealed))
		}
		return nil
	})
}

func (t *txn) activeDevices(ctx context.Context, account ids.ID) ([]ids.ID, error) {
	rows, err := t.q.listActiveDevices(ctx, account[:])
	if err != nil {
		return nil, err
	}
	return toIDs(rows)
}
