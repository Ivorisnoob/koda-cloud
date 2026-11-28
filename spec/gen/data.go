package gen

import (
	"bytes"
	"crypto/ecdh"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// Labels of spec/v1/data.md.
const (
	infoCollectionKey = "koda-cloud/v1/collection-key/" // HKDF info, followed by the collection
	infoSnapshotKey   = "koda-cloud/v1/snapshot-key"    // HKDF info
	ctxOp             = "koda-cloud/v1/op"              // signature context
	ctxSnapshot       = "koda-cloud/v1/snapshot"        // signature context
	ctxOpHash         = "koda-cloud/v1/op-hash"         // hash context
	ctxSnapshotBody   = "koda-cloud/v1/snapshot-body"   // hash context
	ctxOpEnvelope     = "koda-cloud/v1/op-envelope"     // associated data context
	ctxSnapEnvelope   = "koda-cloud/v1/snapshot-envelope"
)

const (
	suiteV1     = 0x01
	segmentSize = 65536
	maxSegments = 1023
)

// opSizes are the ciphertext sizes an op may have.
var opSizes = []int{256, 1024, 4096, 16384, 65536}

func u64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

func collectionKey(ark, accountID []byte, epoch uint64, coll string) []byte {
	return kdf(ark, append(append([]byte{}, accountID...), u64(epoch)...), infoCollectionKey+coll, 32)
}

func opAAD(accountID, deviceID []byte, coll string, seq, epoch uint64) []byte {
	a := append(ctx(ctxOpEnvelope), accountID...)
	a = append(a, deviceID...)
	a = append(a, byte(len(coll)))
	a = append(a, coll...)
	a = append(a, u64(seq)...)
	return append(a, u64(epoch)...)
}

func snapshotAAD(accountID, deviceID []byte, coll string, epoch uint64) []byte {
	a := append(ctx(ctxSnapEnvelope), accountID...)
	a = append(a, deviceID...)
	a = append(a, byte(len(coll)))
	a = append(a, coll...)
	return append(a, u64(epoch)...)
}

func lenPrefixed(b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
}

func sealOp(ck, nonce, aad, signedOp []byte) []byte {
	need := 1 + 24 + 4 + len(signedOp) + 16
	size := 0
	for _, s := range opSizes {
		if s >= need {
			size = s
			break
		}
	}
	if size == 0 {
		panic("op too large")
	}
	padded := make([]byte, size-41)
	copy(padded, lenPrefixed(signedOp))
	return sealX(ck, nonce, aad, padded, append([]byte{suiteV1}, nonce...))
}

// sealX appends AEAD(key, nonce, aad, plain) to out.
func sealX(key, nonce, aad, plain, out []byte) []byte {
	a, err := chacha20poly1305.NewX(key)
	if err != nil {
		panic(err)
	}
	return a.Seal(out, nonce, plain, aad)
}

func snapshotPlainSize(n int) int {
	for _, s := range opSizes {
		if s >= n {
			return s
		}
	}
	s := (n + segmentSize - 1) / segmentSize * segmentSize
	if s > maxSegments*segmentSize {
		panic("snapshot too large")
	}
	return s
}

func segmentNonce(i int, last bool) []byte {
	n := make([]byte, 24)
	binary.BigEndian.PutUint64(n[15:23], uint64(i))
	if last {
		n[23] = 1
	}
	return n
}

// sealSnapshot pads plain and seals it in segments under a key from salt.
// segments, if not nil, reorders or drops segments for rejects.
func sealSnapshot(ck, salt, aad, plain []byte, order func(n int) []int) []byte {
	sk := kdf(ck, salt, infoSnapshotKey, 32)
	padded := make([]byte, snapshotPlainSize(len(plain)))
	copy(padded, plain)
	n := (len(padded) + segmentSize - 1) / segmentSize
	segs := make([][]byte, n)
	for i := range n {
		end := min((i+1)*segmentSize, len(padded))
		segs[i] = sealX(sk, segmentNonce(i, i == n-1), aad, padded[i*segmentSize:end], nil)
	}
	out := append([]byte{suiteV1}, salt...)
	idx := make([]int, n)
	for i := range idx {
		idx[i] = i
	}
	if order != nil {
		idx = order(n)
	}
	for _, i := range idx {
		out = append(out, segs[i]...)
	}
	return out
}

func feedPoint(deviceID []byte, seq uint64, opHash []byte) []byte {
	return msg(nil).bytes(1, deviceID).uint(2, seq).bytes(3, opHash)
}

// opSpec is one op to generate.
type opSpec struct {
	writer    device
	seq       uint64
	prevHash  []byte
	chainSeq  uint64
	chainHash []byte
	hlcMs     uint64
	hlcCount  uint64
	seen      [][]byte
	change    []byte
	nonce     []byte
}

func (o opSpec) payload(accountID []byte, coll string, epoch uint64) []byte {
	m := msg(nil).bytes(1, accountID).bytes(2, o.writer.id).bytes(3, []byte(coll)).uint(4, o.seq).uint(5, epoch).
		bytes(6, o.prevHash).uint(7, o.chainSeq).bytes(8, o.chainHash).uint(9, o.hlcMs).uint(10, o.hlcCount)
	for _, s := range o.seen {
		m = m.bytes(11, s)
	}
	return m.bytes(12, o.change)
}

// DataVectors is spec/vectors/v1/data.json; spec/vectors/README.md
// documents each field.
type DataVectors struct {
	Comment    string            `json:"comment"`
	Contexts   map[string]string `json:"contexts"`
	AccountID  string            `json:"account_id"`
	Epoch      uint64            `json:"epoch"`
	ARK        string            `json:"ark"`
	Collection string            `json:"collection"`
	CK         string            `json:"collection_key"`
	Devices    map[string]string `json:"devices"`
	Ops        []vectorOp        `json:"ops"`
	Snapshot   vectorSnapshot    `json:"snapshot"`
	Rejects    []dataReject      `json:"rejects"`
}

type vectorOp struct {
	Writer     string `json:"writer"`
	DeviceID   string `json:"device_id"`
	Seq        uint64 `json:"seq"`
	Payload    string `json:"payload"`
	Signature  string `json:"signature"`
	SignedOp   string `json:"signed_op"`
	OpHash     string `json:"op_hash"`
	Nonce      string `json:"nonce"`
	AAD        string `json:"aad"`
	Ciphertext string `json:"ciphertext"`
}

type vectorSnapshot struct {
	Writer         string `json:"writer"`
	DeviceID       string `json:"device_id"`
	Body           string `json:"body"`
	BodyHash       string `json:"body_hash"`
	Payload        string `json:"payload"`
	Signature      string `json:"signature"`
	SignedSnapshot string `json:"signed_snapshot"`
	Salt           string `json:"salt"`
	SnapshotKey    string `json:"snapshot_key"`
	AAD            string `json:"aad"`
	PlainSize      int    `json:"plain_size"`
	Segments       int    `json:"segments"`
	Ciphertext     string `json:"ciphertext"`
}

// dataReject is an envelope with the values the server delivered it
// with, which a device must refuse at step.
type dataReject struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Step       int    `json:"step"`
	Reason     string `json:"reason"`
	DeviceID   string `json:"device_id"`
	Seq        uint64 `json:"seq,omitempty"`
	Epoch      uint64 `json:"epoch"`
	Ciphertext string `json:"ciphertext,omitempty"`
	// For snapshots, the ciphertext is these [start, end) byte ranges of
	// the snapshot's ciphertext, joined in order.
	Ranges [][2]int `json:"ranges,omitempty"`
}

func opReject(name string, step int, reason, deviceID string, seq, epoch uint64, ct string) dataReject {
	return dataReject{Name: name, Kind: "op", Step: step, Reason: reason, DeviceID: deviceID, Seq: seq, Epoch: epoch, Ciphertext: ct}
}

// joinRanges joins byte ranges of b.
func joinRanges(b []byte, rs [][2]int) []byte {
	var out []byte
	for _, r := range rs {
		out = append(out, b[r[0]:r[1]]...)
	}
	return out
}

// pattern is n deterministic placeholder bytes.
func pattern(label string, n int) []byte {
	out := make([]byte, 0, n+32)
	for i := 0; len(out) < n; i++ {
		out = append(out, seed(fmt.Sprintf("%s/%d", label, i))...)
	}
	return out[:n]
}

// BuildData builds every data vector, on the account and chain of the
// pairing vectors.
func BuildData() DataVectors {
	h := hex.EncodeToString
	p := BuildPairing(func(_ *ecdh.PublicKey, _ string, _, _ []byte) []byte { return []byte{0} })
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			panic(err)
		}
		return b
	}
	accountID := id("account")
	ark := seed("ark/0")
	const coll = "likes"
	const epoch = 0
	e, n := newDevice("existing"), newDevice("new")
	genesisHash, addHash := unhex(p.Chain[0].LinkHash), unhex(p.Chain[1].LinkHash)
	ck := collectionKey(ark, accountID, epoch, coll)

	base := uint64(baseTimeMs + 120_000)
	specs := []opSpec{
		{writer: e, seq: 1, chainSeq: 0, chainHash: genesisHash, hlcMs: base, change: []byte("placeholder change: like song A")},
		{writer: n, seq: 1, chainSeq: 1, chainHash: addHash, hlcMs: base + 5000, change: []byte("placeholder change: like song B")},
		{writer: n, seq: 2, chainSeq: 1, chainHash: addHash, hlcMs: base + 5000, hlcCount: 1, change: pattern("large change", 600)},
	}
	names := map[string]string{h(e.id): "existing", h(n.id): "new"}
	var ops []vectorOp
	hashes := map[string][]byte{}
	var signedOps [][]byte
	for i, s := range specs {
		if s.seq > 1 {
			s.prevHash = hashes[fmt.Sprintf("%x/%d", s.writer.id, s.seq-1)]
		}
		if i == 2 {
			s.seen = [][]byte{feedPoint(e.id, 1, hashes[fmt.Sprintf("%x/1", e.id)])}
		}
		s.nonce = seed(fmt.Sprintf("op nonce/%d", i))[:24]
		payload := s.payload(accountID, coll, epoch)
		sig := sign(s.writer.dsk, ctxOp, payload)
		signed := msg(nil).bytes(1, payload).bytes(2, sig)
		opHash := sum(ctx(ctxOpHash), payload)
		hashes[fmt.Sprintf("%x/%d", s.writer.id, s.seq)] = opHash
		aad := opAAD(accountID, s.writer.id, coll, s.seq, epoch)
		ct := sealOp(ck, s.nonce, aad, signed)
		signedOps = append(signedOps, signed)
		ops = append(ops, vectorOp{
			Writer: names[h(s.writer.id)], DeviceID: h(s.writer.id), Seq: s.seq, Payload: h(payload), Signature: h(sig),
			SignedOp: h(signed), OpHash: h(opHash), Nonce: h(s.nonce), AAD: h(aad), Ciphertext: h(ct),
		})
	}

	// The snapshot by N, covering every op, with a body that needs two
	// segments.
	body := pattern("snapshot body", 70_000)
	bodyHash := sum(ctx(ctxSnapshotBody), body)
	heads := [][]byte{
		feedPoint(e.id, 1, hashes[fmt.Sprintf("%x/1", e.id)]),
		feedPoint(n.id, 2, hashes[fmt.Sprintf("%x/2", n.id)]),
	}
	sp := msg(nil).bytes(1, accountID).bytes(2, n.id).bytes(3, []byte(coll)).uint(4, epoch).
		uint(5, 1).bytes(6, addHash).uint(7, base+9000).uint(8, 0)
	for _, hd := range heads {
		sp = sp.bytes(9, hd)
	}
	sp = sp.uint(10, uint64(len(body))).bytes(11, bodyHash)
	snapSig := sign(n.dsk, ctxSnapshot, sp)
	signedSnap := msg(nil).bytes(1, sp).bytes(2, snapSig)
	plain := append(lenPrefixed(signedSnap), body...)
	salt := seed("snapshot salt")
	sAAD := snapshotAAD(accountID, n.id, coll, epoch)
	snapCT := sealSnapshot(ck, salt, sAAD, plain, nil)
	plainSize := snapshotPlainSize(len(plain))
	segments := (plainSize + segmentSize - 1) / segmentSize

	// Rejects.
	opCT := func(i int) []byte { return unhex(ops[i].Ciphertext) }
	flip := func(b []byte, at int) []byte {
		c := append([]byte{}, b...)
		c[at] ^= 1
		return c
	}
	// An op signed by the wrong key, and one whose prev_hash breaks the
	// feed, both validly encrypted.
	wrongKey := specs[1]
	wrongPayload := wrongKey.payload(accountID, coll, epoch)
	wrongSigned := msg(nil).bytes(1, wrongPayload).bytes(2, sign(e.dsk, ctxOp, wrongPayload))
	broken := specs[2]
	broken.prevHash = sum([]byte("not the previous op"))
	broken.seen = [][]byte{feedPoint(e.id, 1, hashes[fmt.Sprintf("%x/1", e.id)])}
	brokenPayload := broken.payload(accountID, coll, epoch)
	brokenSigned := msg(nil).bytes(1, brokenPayload).bytes(2, sign(n.dsk, ctxOp, brokenPayload))
	// Padding that is not zero.
	dirty := func() []byte {
		padded := make([]byte, 256-41)
		copy(padded, lenPrefixed(signedOps[0]))
		padded[len(padded)-1] = 1
		nonce := seed("op nonce/dirty")[:24]
		return sealX(ck, nonce, opAAD(accountID, e.id, coll, 1, epoch), padded, append([]byte{suiteV1}, nonce...))
	}()
	mismatch := func() []byte {
		// Encrypted for seq 3 but saying seq 2 inside.
		nonce := seed("op nonce/mismatch")[:24]
		return sealOp(ck, nonce, opAAD(accountID, n.id, coll, 3, epoch), signedOps[2])
	}()
	seg0 := 33 + segmentSize + 16
	truncated := [][2]int{{0, seg0}}
	reordered := [][2]int{{0, 33}, {seg0, len(snapCT)}, {33, seg0}}
	rejects := []dataReject{
		opReject("op_moved_seq", 2, "delivered as seq 2: the associated data differs", h(e.id), 2, epoch, h(opCT(0))),
		opReject("op_other_device", 2, "delivered as written by the other device", h(n.id), 1, epoch, h(opCT(0))),
		opReject("op_other_epoch", 1, "delivered under an epoch with no ARK", h(e.id), 1, 7, h(opCT(0))),
		opReject("op_tampered", 2, "one ciphertext bit flipped", h(e.id), 1, epoch, h(flip(opCT(0), 60))),
		opReject("op_bad_suite", 1, "first byte is not 0x01", h(e.id), 1, epoch, h(flip(opCT(0), 0))),
		opReject("op_bad_size", 1, "ciphertext is not one of the sizes", h(e.id), 1, epoch, h(opCT(0)[:255])),
		opReject("op_dirty_padding", 3, "a padding byte is not zero", h(e.id), 1, epoch, h(dirty)),
		opReject("op_fields_differ", 4, "encrypted for seq 3, but the payload says seq 2", h(n.id), 3, epoch, h(mismatch)),
		opReject("op_wrong_signer", 6, "signed by the existing device's DSK for the new device's op", h(n.id), 1, epoch,
			h(sealOp(ck, seed("op nonce/wrong key")[:24], opAAD(accountID, n.id, coll, 1, epoch), wrongSigned))),
		opReject("op_broken_feed", 7, "prev_hash is not the hash of the new device's op 1", h(n.id), 2, epoch,
			h(sealOp(ck, seed("op nonce/broken")[:24], opAAD(accountID, n.id, coll, 2, epoch), brokenSigned))),
		{Name: "snapshot_truncated", Kind: "snapshot", Step: 2, Reason: "the last segment dropped", DeviceID: h(n.id), Epoch: epoch,
			Ranges: truncated},
		{Name: "snapshot_reordered", Kind: "snapshot", Step: 2, Reason: "segments swapped", DeviceID: h(n.id), Epoch: epoch,
			Ranges: reordered},
		{Name: "snapshot_other_device", Kind: "snapshot", Step: 2, Reason: "listed as written by the existing device", DeviceID: h(e.id), Epoch: epoch,
			Ranges: [][2]int{{0, len(snapCT)}}},
	}
	// The ranges are exactly those ciphertexts.
	if !bytes.Equal(joinRanges(snapCT, truncated), sealSnapshot(ck, salt, sAAD, plain, func(int) []int { return []int{0} })) ||
		!bytes.Equal(joinRanges(snapCT, reordered), sealSnapshot(ck, salt, sAAD, plain, func(int) []int { return []int{1, 0} })) {
		panic("snapshot reject ranges")
	}

	return DataVectors{
		Comment: "Op and snapshot vectors (spec/v1/data.md), on the account of pairing.json. Generated by spec/gen; do not edit.",
		Contexts: map[string]string{
			"collection_key_info": infoCollectionKey, "snapshot_key_info": infoSnapshotKey,
			"op": ctxOp, "snapshot": ctxSnapshot, "op_hash": ctxOpHash, "snapshot_body": ctxSnapshotBody,
			"op_envelope": ctxOpEnvelope, "snapshot_envelope": ctxSnapEnvelope,
		},
		AccountID: h(accountID), Epoch: epoch, ARK: h(ark), Collection: coll, CK: h(ck),
		Devices: map[string]string{"existing": h(e.id), "new": h(n.id)},
		Ops:     ops,
		Snapshot: vectorSnapshot{
			Writer: "new", DeviceID: h(n.id), Body: h(body), BodyHash: h(bodyHash), Payload: h(sp), Signature: h(snapSig),
			SignedSnapshot: h(signedSnap), Salt: h(salt), SnapshotKey: h(kdf(ck, salt, infoSnapshotKey, 32)), AAD: h(sAAD),
			PlainSize: plainSize, Segments: segments, Ciphertext: h(snapCT),
		},
		Rejects: rejects,
	}
}
