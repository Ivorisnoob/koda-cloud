// Mail queries for PostgreSQL; see mail.go.

package store

import (
	"context"

	"github.com/Ivorisnoob/koda-cloud/server/internal/store/postgres/pgdb"
)

func (s pgQueries) lockMailQueue(ctx context.Context, deviceID []byte) (queueRow, error) {
	r, err := s.q.LockMailQueue(ctx, deviceID)
	return queueRow(r), pgNotFound(err)
}

func (s pgQueries) getMailQueue(ctx context.Context, deviceID []byte) (queueRow, error) {
	r, err := s.q.GetMailQueue(ctx, deviceID)
	return queueRow(r), pgNotFound(err)
}

func (s pgQueries) deleteMailQueue(ctx context.Context, deviceID []byte) error {
	return s.q.DeleteMailQueue(ctx, deviceID)
}

func (s pgQueries) setMailQueue(ctx context.Context, deviceID []byte, lastN, items, bytes int64) error {
	return s.q.SetMailQueue(ctx, pgdb.SetMailQueueParams{LastN: lastN, Items: items, Bytes: bytes, DeviceID: deviceID})
}

func (s pgQueries) insertMailBody(ctx context.Context, id, body []byte, createdMs int64) error {
	return s.q.InsertMailBody(ctx, pgdb.InsertMailBodyParams{ID: id, Body: body, CreatedMs: createdMs})
}

func (s pgQueries) insertMail(ctx context.Context, r mailRow) error {
	return s.q.InsertMail(ctx, pgdb.InsertMailParams(r))
}

func (s pgQueries) measureMail(ctx context.Context, deviceID []byte) (measureRow, error) {
	r, err := s.q.MeasureMail(ctx, deviceID)
	return measureRow(r), pgNotFound(err)
}

func (s pgQueries) listMailSizes(ctx context.Context, deviceID []byte, afterN int64, maxRows int32) ([]mailSizeRow, error) {
	rows, err := s.q.ListMailSizes(ctx, pgdb.ListMailSizesParams{DeviceID: deviceID, AfterN: afterN, MaxRows: maxRows})
	return mapRows(rows, err, func(r pgdb.ListMailSizesRow) mailSizeRow { return mailSizeRow(r) })
}

func (s pgQueries) listMail(ctx context.Context, deviceID []byte, afterN, toN int64) ([]storedMailRow, error) {
	rows, err := s.q.ListMail(ctx, pgdb.ListMailParams{DeviceID: deviceID, AfterN: afterN, ToN: toN})
	return mapRows(rows, err, func(r pgdb.ListMailRow) storedMailRow { return storedMailRow(r) })
}

func (s pgQueries) deleteMailBodiesUpTo(ctx context.Context, deviceID []byte, toN int64) error {
	return s.q.DeleteMailBodiesUpTo(ctx, pgdb.DeleteMailBodiesUpToParams{DeviceID: deviceID, ToN: toN})
}

func (s pgQueries) deleteMailUpTo(ctx context.Context, deviceID []byte, toN int64) error {
	return s.q.DeleteMailUpTo(ctx, pgdb.DeleteMailUpToParams{DeviceID: deviceID, ToN: toN})
}

func (s pgQueries) deleteMailSlot(ctx context.Context, deviceID, groupID, fromDeviceID []byte, slot int64) ([][]byte, error) {
	return s.q.DeleteMailSlot(ctx, pgdb.DeleteMailSlotParams{DeviceID: deviceID, GroupID: groupID, FromDeviceID: fromDeviceID, Slot: slot})
}

func (s pgQueries) deleteLettersFrom(ctx context.Context, deviceID, fromAccountID []byte) ([][]byte, error) {
	return s.q.DeleteLettersFrom(ctx, pgdb.DeleteLettersFromParams{DeviceID: deviceID, FromAccountID: fromAccountID})
}

func (s pgQueries) deleteMailFrom(ctx context.Context, deviceID, fromAccountID []byte) ([][]byte, error) {
	return s.q.DeleteMailFrom(ctx, pgdb.DeleteMailFromParams{DeviceID: deviceID, FromAccountID: fromAccountID})
}

func (s pgQueries) deleteUnusedMailBody(ctx context.Context, id []byte) error {
	return s.q.DeleteUnusedMailBody(ctx, id)
}

func (s pgQueries) listDevicesWithMailFrom(ctx context.Context, fromAccountID []byte) ([][]byte, error) {
	return s.q.ListDevicesWithMailFrom(ctx, fromAccountID)
}

func (s pgQueries) listOldMail(ctx context.Context, receivedMs int64, maxRows int32) ([]oldMailRow, error) {
	rows, err := s.q.ListOldMail(ctx, pgdb.ListOldMailParams{ReceivedMs: receivedMs, MaxRows: maxRows})
	return mapRows(rows, err, func(r pgdb.ListOldMailRow) oldMailRow { return oldMailRow(r) })
}

func (s pgQueries) insertSentLetter(ctx context.Context, accountID, letterID []byte, createdMs int64) (int64, error) {
	return s.q.InsertSentLetter(ctx, pgdb.InsertSentLetterParams{AccountID: accountID, LetterID: letterID, CreatedMs: createdMs})
}
