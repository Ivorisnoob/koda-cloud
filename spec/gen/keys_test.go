package gen

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/cryptotest"
)

var keysPath = filepath.Join("..", "vectors", "v1", "keys.json")

// TestKeyVectors checks spec/vectors/v1/keys.json against the generator, or
// rewrites it with -update. HPKE sealing is randomized, so each stored
// sealed value must open, under the key and associated data the generator
// seals it with, to exactly the plaintext it builds.
func TestKeyVectors(t *testing.T) {
	if *update {
		cryptotest.SetGlobalRandom(t, 2)
		if err := os.WriteFile(keysPath, encode(t, BuildKeys(freshSeal)), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	stored, err := os.ReadFile(keysPath)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	var file KeyVectors
	if err := json.Unmarshal(stored, &file); err != nil {
		t.Fatal(err)
	}
	var sealed [][]byte
	for _, u := range file.Updates {
		sealed = append(sealed, mustHex(t, u.Sealed))
	}
	for _, r := range file.Rejects {
		sealed = append(sealed, mustHex(t, r.Sealed))
	}
	privates := map[string]*ecdh.PrivateKey{}
	for _, d := range file.Devices {
		k, err := ecdh.X25519().NewPrivateKey(mustHex(t, d.DXKPrivate))
		if err != nil {
			t.Fatal(err)
		}
		privates[string(k.PublicKey().Bytes())] = k
	}
	next := 0
	reuse := func(recipient *ecdh.PublicKey, info string, aad, plaintext []byte) []byte {
		if next >= len(sealed) {
			t.Fatalf("the generator seals more values than the file holds")
		}
		s := sealed[next]
		next++
		k, ok := privates[string(recipient.Bytes())]
		if !ok {
			t.Fatalf("sealed to a key the file has no device for")
		}
		got, err := openSealed(k, info, aad, s)
		if err != nil || !bytes.Equal(got, plaintext) {
			t.Fatalf("stored sealed value %d does not open to the generator's plaintext: %v", next-1, err)
		}
		return s
	}
	if want := encode(t, BuildKeys(reuse)); !bytes.Equal(bytes.ReplaceAll(stored, []byte("\r\n"), []byte("\n")), want) {
		t.Fatalf("%s is out of date; run go test ./... -update in spec/gen", keysPath)
	}
}

// The chain of keys.json begins with the chain of pairing.json, so the
// devices' pairing secrets are where their key updates start.
func TestKeyChainContinuesPairing(t *testing.T) {
	_, _, _, _, genesis, add := pairingChain()
	p := BuildPairing(freshSeal)
	if p.Chain[0].LinkHash != hex.EncodeToString(genesis.hash) || p.Chain[1].LinkHash != hex.EncodeToString(add.hash) {
		t.Fatal("keys.json's chain does not start as pairing.json's")
	}
}

// keyReceiver follows spec/v1/keys.md, "Receiving", written from the spec
// rather than from the generator, for one device of the chain.
type keyReceiver struct {
	accountID []byte
	deviceID  []byte
	dxk       *ecdh.PrivateKey
	// From the verified chain.
	hash     map[uint64][]byte
	kind     map[uint64]int // 12 remove_device, 13 rotate_epoch, others 0
	newEpoch map[uint64]uint64
	aikAfter map[uint64][]byte
	newAIK   map[uint64][]byte
}

// strict decodes a message whose fields are all bytes or varints of the
// given numbers, each at most once.
func strict(b []byte, schema map[int]int) (decoded, error) {
	fs, err := fields(b)
	if err != nil {
		return nil, err
	}
	d := decoded{}
	for _, f := range fs {
		wire, ok := schema[f.num]
		if !ok || wire != f.wire || len(d[f.num]) > 0 {
			return nil, errors.New("not in the schema")
		}
		d[f.num] = append(d[f.num], f)
	}
	return d, nil
}

func (r *keyReceiver) receive(seq, newest uint64, sealed []byte) error {
	// 1
	if len(sealed) < 48 || len(sealed) > 512 {
		return refuse(1, "size")
	}
	signed, err := openSealed(r.dxk, infoKeyUpdate, keyUpdateAAD(r.accountID, seq, r.deviceID), sealed)
	if err != nil {
		return refuse(1, "does not open")
	}
	// 2
	s, err := strict(signed, map[int]int{1: 2, 2: 2})
	if err != nil {
		return refuse(2, "SignedKeyUpdate")
	}
	contents := s.b(1)
	c, err := strict(contents, map[int]int{1: 2, 2: 0, 3: 2, 4: 2, 5: 0, 6: 2, 7: 2})
	if err != nil {
		return refuse(2, "KeyUpdateContents")
	}
	// 3
	if !bytes.Equal(c.b(1), r.accountID) || c.u(2) != seq || !bytes.Equal(c.b(4), r.deviceID) {
		return refuse(3, "not for this device and seq")
	}
	if h, ok := r.hash[seq]; !ok || !bytes.Equal(h, c.b(3)) || r.kind[seq] == 0 {
		return refuse(3, "not the link at seq, or not one that changes the secrets")
	}
	// 4
	if !ed25519.Verify(r.aikAfter[seq], append(ctx(ctxKeyUpdate), contents...), s.b(2)) {
		return refuse(4, "signature")
	}
	// 5
	if c.u(5) != r.newEpoch[seq] || c.u(5) != newest+1 || len(c.b(6)) != 32 {
		return refuse(5, "epoch or ark")
	}
	seedB := c.b(7)
	switch r.kind[seq] {
	case 12:
		if len(seedB) != 32 || !bytes.Equal(pub(ed25519.NewKeyFromSeed(seedB)), r.newAIK[seq]) {
			return refuse(5, "aik seed")
		}
	case 13:
		if len(seedB) != 0 {
			return refuse(5, "a rotation carries no aik")
		}
	}
	return nil
}

func TestKeyReceiver(t *testing.T) {
	v := BuildKeys(freshSeal)
	base := keyReceiver{accountID: mustHex(t, v.AccountID), hash: map[uint64][]byte{}, kind: map[uint64]int{},
		newEpoch: map[uint64]uint64{}, aikAfter: map[uint64][]byte{}, newAIK: map[uint64][]byte{}}
	var aik []byte
	epoch := uint64(0)
	for _, l := range v.Chain {
		p, err := decode(mustHex(t, l.SignedPayload))
		if err != nil {
			t.Fatal(err)
		}
		base.hash[l.Seq] = mustHex(t, l.LinkHash)
		switch {
		case len(p[10]) > 0:
			g, _ := decode(p.b(10))
			aik = g.b(1)
		case len(p[12]) > 0:
			rd, _ := decode(p.b(12))
			base.kind[l.Seq] = 12
			epoch = rd.u(2)
			aik = rd.b(3)
			base.newAIK[l.Seq] = aik
		case len(p[13]) > 0:
			rot, _ := decode(p.b(13))
			base.kind[l.Seq] = 13
			epoch = rot.u(1)
		}
		base.newEpoch[l.Seq] = epoch
		base.aikAfter[l.Seq] = aik
	}
	recv := func(name string) *keyReceiver {
		d := v.Devices[name]
		k, err := ecdh.X25519().NewPrivateKey(mustHex(t, d.DXKPrivate))
		if err != nil {
			t.Fatal(err)
		}
		r := base
		r.deviceID, r.dxk = mustHex(t, d.DeviceID), k
		return &r
	}
	for _, u := range v.Updates {
		if err := recv(u.Recipient).receive(u.Seq, u.Epoch-1, mustHex(t, u.Sealed)); err != nil {
			t.Errorf("update for %s at %d refused: %v", u.Recipient, u.Seq, err)
		}
	}
	for _, rj := range v.Rejects {
		err := recv(rj.Recipient).receive(rj.Seq, base.newEpoch[rj.Seq]-1, mustHex(t, rj.Sealed))
		var rf refusal
		if !errors.As(err, &rf) || rf.step != rj.Step {
			t.Errorf("%s: got %v, want refusal at step %d", rj.Name, err, rj.Step)
		}
	}
}
