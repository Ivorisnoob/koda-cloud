// Mail queries for SQLite; see mail.go.

package store

import (
	"context"

	"github.com/Ivorisnoob/koda-cloud/server/internal/store/sqlite/sqlitedb"
)

func (s sqliteQueries) lockMailQueue(ctx context.Context, deviceID []byte) (queueRow, error) {
	r, err := s.q.LockMailQueue(ctx, deviceID)
	return queueRow(r), notFound(err)
}

func (s sqliteQueries) getMailQueue(ctx context.Context, deviceID []byte) (queueRow, error) {
	r, err := s.q.GetMailQueue(ctx, deviceID)
	return queueRow(r), notFound(err)
}

func (s sqliteQueries) deleteMailQueue(ctx context.Context, deviceID []byte) error {
	return s.q.DeleteMailQueue(ctx, deviceID)
}

func (s sqliteQueries) setMailQueue(ctx context.Context, deviceID []byte, lastN, items, bytes int64) error {
	return s.q.SetMailQueue(ctx, sqlitedb.SetMailQueueParams{LastN: lastN, Items: items, Bytes: bytes, DeviceID: deviceID})
}

func (s sqliteQueries) insertMailBody(ctx context.Context, id, body []byte, createdMs int64) error {
	return s.q.InsertMailBody(ctx, sqlitedb.InsertMailBodyParams{ID: id, Body: body, CreatedMs: createdMs})
}

func (s sqliteQueries) insertMail(ctx context.Context, r mailRow) error {
	return s.q.InsertMail(ctx, sqlitedb.InsertMailParams(r))
}

func (s sqliteQueries) measureMail(ctx context.Context, deviceID []byte) (measureRow, error) {
	r, err := s.q.MeasureMail(ctx, deviceID)
	return measureRow(r), notFound(err)
}

func (s sqliteQueries) listMailSizes(ctx context.Context, deviceID []byte, afterN int64, maxRows int32) ([]mailSizeRow, error) {
	rows, err := s.q.ListMailSizes(ctx, sqlitedb.ListMailSizesParams{DeviceID: deviceID, AfterN: afterN, MaxRows: int64(maxRows)})
	return mapRows(rows, err, func(r sqlitedb.ListMailSizesRow) mailSizeRow { return mailSizeRow(r) })
}

func (s sqliteQueries) listMail(ctx context.Context, deviceID []byte, afterN, toN int64) ([]storedMailRow, error) {
	rows, err := s.q.ListMail(ctx, sqlitedb.ListMailParams{DeviceID: deviceID, AfterN: afterN, ToN: toN})
	return mapRows(rows, err, func(r sqlitedb.ListMailRow) storedMailRow { return storedMailRow(r) })
}

func (s sqliteQueries) deleteMailBodiesUpTo(ctx context.Context, deviceID []byte, toN int64) error {
	return s.q.DeleteMailBodiesUpTo(ctx, sqlitedb.DeleteMailBodiesUpToParams{DeviceID: deviceID, ToN: toN})
}

func (s sqliteQueries) deleteMailUpTo(ctx context.Context, deviceID []byte, toN int64) error {
	return s.q.DeleteMailUpTo(ctx, sqlitedb.DeleteMailUpToParams{DeviceID: deviceID, ToN: toN})
}

func (s sqliteQueries) deleteMailSlot(ctx context.Context, deviceID, groupID, fromDeviceID []byte, slot int64) ([][]byte, error) {
	return s.q.DeleteMailSlot(ctx, sqlitedb.DeleteMailSlotParams{DeviceID: deviceID, GroupID: groupID, FromDeviceID: fromDeviceID, Slot: slot})
}

func (s sqliteQueries) deleteLettersFrom(ctx context.Context, deviceID, fromAccountID []byte) ([][]byte, error) {
	return s.q.DeleteLettersFrom(ctx, sqlitedb.DeleteLettersFromParams{DeviceID: deviceID, FromAccountID: fromAccountID})
}

func (s sqliteQueries) deleteMailFrom(ctx context.Context, deviceID, fromAccountID []byte) ([][]byte, error) {
	return s.q.DeleteMailFrom(ctx, sqlitedb.DeleteMailFromParams{DeviceID: deviceID, FromAccountID: fromAccountID})
}

func (s sqliteQueries) deleteUnusedMailBody(ctx context.Context, id []byte) error {
	return s.q.DeleteUnusedMailBody(ctx, id)
}

func (s sqliteQueries) listDevicesWithMailFrom(ctx context.Context, fromAccountID []byte) ([][]byte, error) {
	return s.q.ListDevicesWithMailFrom(ctx, fromAccountID)
}

func (s sqliteQueries) listOldMail(ctx context.Context, receivedMs int64, maxRows int32) ([]oldMailRow, error) {
	rows, err := s.q.ListOldMail(ctx, sqlitedb.ListOldMailParams{ReceivedMs: receivedMs, MaxRows: int64(maxRows)})
	return mapRows(rows, err, func(r sqlitedb.ListOldMailRow) oldMailRow { return oldMailRow(r) })
}

func (s sqliteQueries) insertSentLetter(ctx context.Context, accountID, letterID []byte, createdMs int64) (int64, error) {
	return s.q.InsertSentLetter(ctx, sqlitedb.InsertSentLetterParams{AccountID: accountID, LetterID: letterID, CreatedMs: createdMs})
}
