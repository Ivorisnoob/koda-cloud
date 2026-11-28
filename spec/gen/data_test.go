package gen

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

var dataPath = filepath.Join("..", "vectors", "v1", "data.json")

// TestDataVectors checks spec/vectors/v1/data.json against the generator,
// or rewrites it with -update.
func TestDataVectors(t *testing.T) {
	out := encode(t, BuildData())
	if *update {
		if err := os.WriteFile(dataPath, out, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	stored, err := os.ReadFile(dataPath)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if !bytes.Equal(bytes.ReplaceAll(stored, []byte("\r\n"), []byte("\n")), out) {
		t.Fatalf("%s is out of date; run go test ./... -update in spec/gen", dataPath)
	}
}

// receiver follows spec/v1/data.md, "Receiving an op" and "Receiving a
// snapshot", written from the spec rather than from the generator, and
// says at which step it refuses.
type receiver struct {
	accountID []byte
	arks      map[uint64][]byte
	// The verified chain: link hash by seq, and which devices are active at
	// each seq with their DSKs.
	chain  map[uint64][]byte
	active map[uint64]map[string]ed25519.PublicKey
	epochs map[uint64]uint64
	// Last applied (seq, op hash) per feed.
	last map[string]fp
}

type fp struct {
	seq  uint64
	hash []byte
}

type refusal struct {
	step int
	why  string
}

func (r refusal) Error() string { return fmt.Sprintf("step %d: %s", r.step, r.why) }

func refuse(step int, f string, a ...any) error { return refusal{step, fmt.Sprintf(f, a...)} }

// field is one decoded protobuf field.
type field struct {
	num  int
	wire int
	v    uint64
	b    []byte
}

// fields decodes a message strictly enough for the vectors: known wire
// types, fields in ascending order except repeated ones, no trailing bytes.
func fields(b []byte) ([]field, error) {
	var out []field
	for len(b) > 0 {
		key, n := binary.Uvarint(b)
		if n <= 0 {
			return nil, errors.New("bad key")
		}
		b = b[n:]
		f := field{num: int(key >> 3), wire: int(key & 7)}
		switch f.wire {
		case 0:
			f.v, n = binary.Uvarint(b)
			if n <= 0 {
				return nil, errors.New("bad varint")
			}
			b = b[n:]
		case 2:
			l, n := binary.Uvarint(b)
			if n <= 0 || l > uint64(len(b)-n) {
				return nil, errors.New("bad length")
			}
			f.b = b[n : n+int(l)]
			b = b[n+int(l):]
		default:
			return nil, errors.New("bad wire type")
		}
		if len(out) > 0 && out[len(out)-1].num > f.num {
			return nil, errors.New("fields out of order")
		}
		out = append(out, f)
	}
	return out, nil
}

type decoded map[int][]field

func decode(b []byte) (decoded, error) {
	fs, err := fields(b)
	if err != nil {
		return nil, err
	}
	d := decoded{}
	for _, f := range fs {
		d[f.num] = append(d[f.num], f)
	}
	return d, nil
}

func (d decoded) b(n int) []byte {
	if len(d[n]) == 0 {
		return nil
	}
	return d[n][0].b
}

func (d decoded) u(n int) uint64 {
	if len(d[n]) == 0 {
		return 0
	}
	return d[n][0].v
}

func (r *receiver) chainCheck(step int, deviceID []byte, chainSeq uint64, chainHash []byte, epoch uint64) (ed25519.PublicKey, error) {
	if h, ok := r.chain[chainSeq]; !ok || !bytes.Equal(h, chainHash) {
		return nil, refuse(step, "chain head is not in the verified chain")
	}
	dsk, ok := r.active[chainSeq][string(deviceID)]
	if !ok {
		return nil, refuse(step, "writer not active at its chain head")
	}
	if r.epochs[chainSeq] != epoch {
		return nil, refuse(step, "epoch is not the chain's there")
	}
	return dsk, nil
}

func (r *receiver) receiveOp(deviceID []byte, coll string, seq, epoch uint64, ct []byte) error {
	// 1
	sizeOK := false
	for _, s := range opSizes {
		sizeOK = sizeOK || len(ct) == s
	}
	if !sizeOK || ct[0] != 0x01 {
		return refuse(1, "size or suite")
	}
	ark, ok := r.arks[epoch]
	if !ok {
		return refuse(1, "no ARK for epoch %d", epoch)
	}
	// 2
	a, _ := chacha20poly1305.NewX(collectionKey(ark, r.accountID, epoch, coll))
	padded, err := a.Open(nil, ct[1:25], ct[25:], opAAD(r.accountID, deviceID, coll, seq, epoch))
	if err != nil {
		return refuse(2, "does not open")
	}
	// 3
	l := binary.BigEndian.Uint32(padded)
	if uint64(l) > uint64(len(padded)-4) {
		return refuse(3, "length")
	}
	for _, c := range padded[4+l:] {
		if c != 0 {
			return refuse(3, "padding not zero")
		}
	}
	signed, err := decode(padded[4 : 4+l])
	if err != nil {
		return refuse(3, "SignedOp: %v", err)
	}
	payload := signed.b(1)
	p, err := decode(payload)
	if err != nil {
		return refuse(3, "OpPayload: %v", err)
	}
	// 4
	if !bytes.Equal(p.b(1), r.accountID) || !bytes.Equal(p.b(2), deviceID) || string(p.b(3)) != coll || p.u(4) != seq || p.u(5) != epoch {
		return refuse(4, "fields differ from the envelope's")
	}
	// 5
	dsk, err := r.chainCheck(5, deviceID, p.u(7), p.b(8), epoch)
	if err != nil {
		return err
	}
	// 6
	if !ed25519.Verify(dsk, append(ctx(ctxOp), payload...), signed.b(2)) {
		return refuse(6, "signature")
	}
	// 7
	key := string(deviceID) + "/" + coll
	prev := r.last[key]
	if seq != prev.seq+1 || !bytes.Equal(p.b(6), prev.hash) {
		return refuse(7, "does not continue the feed")
	}
	r.last[key] = fp{seq, sum(ctx(ctxOpHash), payload)}
	return nil
}

type listedHead struct {
	deviceID []byte
	seq      uint64
}

func (r *receiver) receiveSnapshot(deviceID []byte, coll string, epoch uint64, heads []listedHead, ct []byte) error {
	// 1
	if len(ct) < 33+17 || ct[0] != 0x01 {
		return refuse(1, "size or suite")
	}
	ark, ok := r.arks[epoch]
	if !ok {
		return refuse(1, "no ARK")
	}
	rest := ct[33:]
	full := segmentSize + 16
	if tail := len(rest) % full; tail != 0 && tail < 17 {
		return refuse(1, "not whole segments")
	}
	// 2
	sk := kdf(collectionKey(ark, r.accountID, epoch, coll), ct[1:33], infoSnapshotKey, 32)
	a, _ := chacha20poly1305.NewX(sk)
	aad := snapshotAAD(r.accountID, deviceID, coll, epoch)
	var plain []byte
	for i := 0; len(rest) > 0; i++ {
		n := min(full, len(rest))
		last := n == len(rest)
		pt, err := a.Open(nil, segmentNonce(i, last), rest[:n], aad)
		if err != nil {
			return refuse(2, "segment %d does not open", i)
		}
		plain = append(plain, pt...)
		rest = rest[n:]
	}
	// 3
	l := binary.BigEndian.Uint32(plain)
	if l > 131072 || uint64(l) > uint64(len(plain)-4) {
		return refuse(3, "header length")
	}
	signed, err := decode(plain[4 : 4+l])
	if err != nil {
		return refuse(3, "SignedSnapshot")
	}
	payload := signed.b(1)
	p, err := decode(payload)
	if err != nil {
		return refuse(3, "SnapshotPayload")
	}
	body := plain[4+l:]
	size := p.u(10)
	if size > uint64(len(body)) {
		return refuse(3, "body size")
	}
	for _, c := range body[size:] {
		if c != 0 {
			return refuse(3, "padding not zero")
		}
	}
	if !bytes.Equal(sum(ctx(ctxSnapshotBody), body[:size]), p.b(11)) {
		return refuse(3, "body hash")
	}
	// 4
	if !bytes.Equal(p.b(1), r.accountID) || !bytes.Equal(p.b(2), deviceID) || string(p.b(3)) != coll || p.u(4) != epoch {
		return refuse(4, "fields differ from the listing's")
	}
	if len(p[9]) != len(heads) {
		return refuse(4, "heads differ from the listing's")
	}
	for i, f := range p[9] {
		hd, err := decode(f.b)
		if err != nil || !bytes.Equal(hd.b(1), heads[i].deviceID) || hd.u(2) != heads[i].seq {
			return refuse(4, "heads differ from the listing's")
		}
	}
	dsk, err := r.chainCheck(4, deviceID, p.u(5), p.b(6), epoch)
	if err != nil {
		return err
	}
	if !ed25519.Verify(dsk, append(ctx(ctxSnapshot), payload...), signed.b(2)) {
		return refuse(4, "signature")
	}
	return nil
}

// TestDataReceiver runs the vectors through the receiver: every op and the
// snapshot verify, and every reject is refused at the step it names.
func TestDataReceiver(t *testing.T) {
	var v DataVectors
	if err := json.Unmarshal(encode(t, BuildData()), &v); err != nil {
		t.Fatal(err)
	}
	var p PairingVectors
	if err := json.Unmarshal(encode(t, BuildPairing(freshSeal)), &p); err != nil {
		t.Fatal(err)
	}
	dskOf := func(d vectorDevice) ed25519.PublicKey { return mustHex(t, d.DSKPublic) }
	e, n := string(mustHex(t, p.DeviceE.DeviceID)), string(mustHex(t, p.DeviceN.DeviceID))
	fresh := func() *receiver {
		return &receiver{
			accountID: mustHex(t, v.AccountID),
			arks:      map[uint64][]byte{0: mustHex(t, v.ARK)},
			chain:     map[uint64][]byte{0: mustHex(t, p.Chain[0].LinkHash), 1: mustHex(t, p.Chain[1].LinkHash)},
			active: map[uint64]map[string]ed25519.PublicKey{
				0: {e: dskOf(p.DeviceE)},
				1: {e: dskOf(p.DeviceE), n: dskOf(p.DeviceN)},
			},
			epochs: map[uint64]uint64{0: 0, 1: 0},
			last:   map[string]fp{},
		}
	}
	r := fresh()
	for _, o := range v.Ops {
		if err := r.receiveOp(mustHex(t, o.DeviceID), v.Collection, o.Seq, v.Epoch, mustHex(t, o.Ciphertext)); err != nil {
			t.Fatalf("op %s/%d: %v", o.Writer, o.Seq, err)
		}
	}
	heads := []listedHead{{[]byte(e), 1}, {[]byte(n), 2}}
	s := v.Snapshot
	if err := r.receiveSnapshot(mustHex(t, s.DeviceID), v.Collection, v.Epoch, heads, mustHex(t, s.Ciphertext)); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if want := 33 + s.PlainSize + 16*s.Segments; len(s.Ciphertext)/2 != want || s.Segments != 2 {
		t.Fatalf("snapshot ciphertext %d bytes, %d segments", len(s.Ciphertext)/2, s.Segments)
	}
	if n := len(v.Ops[2].Ciphertext) / 2; n != 1024 {
		t.Fatalf("the large op is %d bytes", n)
	}

	for _, rj := range v.Rejects {
		r := fresh()
		// Ops that continue a feed need the ones before them applied.
		for _, o := range v.Ops {
			if o.DeviceID == rj.DeviceID && o.Seq < rj.Seq {
				if err := r.receiveOp(mustHex(t, o.DeviceID), v.Collection, o.Seq, v.Epoch, mustHex(t, o.Ciphertext)); err != nil {
					t.Fatal(err)
				}
			}
		}
		var err error
		if rj.Kind == "op" {
			err = r.receiveOp(mustHex(t, rj.DeviceID), v.Collection, rj.Seq, rj.Epoch, mustHex(t, rj.Ciphertext))
		} else {
			err = r.receiveSnapshot(mustHex(t, rj.DeviceID), v.Collection, rj.Epoch, heads, joinRanges(mustHex(t, s.Ciphertext), rj.Ranges))
		}
		var ref refusal
		if !errors.As(err, &ref) || ref.step != rj.Step {
			t.Errorf("%s: got %v, want a refusal at step %d", rj.Name, err, rj.Step)
		}
	}
}
