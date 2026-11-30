// Key updates (spec/v1/keys.md): the new epoch's ARK, and for a removal the
// new AIK, sealed to each device active after a remove_device or
// rotate_epoch link. The store keeps them as opaque bytes beside the link,
// written in the transaction that stores it, and hands each device its own.

package store

import (
	"context"
	"errors"
	"math"

	"github.com/Ivorisnoob/koda-cloud/server/internal/chain"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
)

// ErrKeyUpdates is a link that changes the account secrets whose key
// updates do not name exactly the devices active after it, or key updates
// sent with any other link.
var ErrKeyUpdates = errors.New("store: key updates do not match the devices")

// KeyUpdate is one device's sealed key update, as submitted.
type KeyUpdate struct {
	DeviceID ids.ID
	Sealed   []byte
}

// StoredKeyUpdate is a key update as a device fetches it.
type StoredKeyUpdate struct {
	Seq    uint64
	Sealed []byte
}

type keyUpdateRow struct {
	Seq    int64
	Sealed []byte
}

// KeyUpdates lists a device's key updates with seq > after, ascending, at
// most limit of them.
func (d *DB) KeyUpdates(ctx context.Context, accountID, deviceID ids.ID, after uint64, limit int) ([]StoredKeyUpdate, error) {
	if after > math.MaxInt64 || limit <= 0 || limit > math.MaxInt32 {
		return nil, nil
	}
	rows, err := d.b.q().listKeyUpdates(ctx, accountID[:], deviceID[:], int64(after), int32(limit))
	if err != nil {
		return nil, err
	}
	out := make([]StoredKeyUpdate, len(rows))
	for i, r := range rows {
		out[i] = StoredKeyUpdate{Seq: uint64(r.Seq), Sealed: r.Sealed}
	}
	return out, nil
}

// storeKeyUpdates writes the key updates of an accepted link, inside the
// transaction that stores it and before the link's own effects: they must
// name exactly the devices active after the link (for a removal, every
// active device but the one removed), each once. A link that does not change
// the secrets takes none.
func storeKeyUpdates(ctx context.Context, q queries, accountID ids.ID, l *chain.Link, seq int64, updates []KeyUpdate) error {
	if !chain.ChangesSecrets(l.Kind) {
		if len(updates) > 0 {
			return ErrKeyUpdates
		}
		return nil
	}
	active, err := q.listActiveDevices(ctx, accountID[:])
	if err != nil {
		return err
	}
	want := make(map[ids.ID]bool, len(active))
	for _, b := range active {
		id, err := ids.FromBytes(b)
		if err != nil {
			return err
		}
		if l.Kind == chain.KindRemoveDevice && id == l.TargetDevice {
			continue
		}
		want[id] = true
	}
	if len(updates) != len(want) {
		return ErrKeyUpdates
	}
	for _, u := range updates {
		if !want[u.DeviceID] {
			// Not active after the link, or named twice.
			return ErrKeyUpdates
		}
		delete(want, u.DeviceID)
		if err := q.insertKeyUpdate(ctx, accountID[:], seq, u.DeviceID[:], u.Sealed); err != nil {
			return err
		}
	}
	return nil
}
