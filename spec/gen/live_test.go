package gen

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

var livePath = filepath.Join("..", "vectors", "v1", "live.json")

// TestLiveVectors checks spec/vectors/v1/live.json against the generator,
// or rewrites it with -update.
func TestLiveVectors(t *testing.T) {
	out := encode(t, BuildLive())
	if *update {
		if err := os.WriteFile(livePath, out, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	stored, err := os.ReadFile(livePath)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if !bytes.Equal(bytes.ReplaceAll(stored, []byte("\r\n"), []byte("\n")), out) {
		t.Fatalf("%s is out of date; run go test ./... -update in spec/gen", livePath)
	}
}

// TestLiveMessagesOpen opens every message as live.md's steps 1 to 3 and
// 5 say, written from the spec: one of the sizes, the v1 suite, epoch 0,
// opens under PK(0) with the delivered sender, a zero-padded SignedSelf
// whose signature verifies under the sender's DSK.
func TestLiveMessagesOpen(t *testing.T) {
	v := BuildLive()
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	accountID, _, e, n, _, _ := pairingChain()
	pk := presenceKey(seed("ark/0"), accountID, 0)
	if hex.EncodeToString(pk) != v.PresenceKey {
		t.Fatal("presence key")
	}
	dsks := map[string]ed25519.PublicKey{hex.EncodeToString(e.id): pub(e.dsk), hex.EncodeToString(n.id): pub(n.dsk)}
	a, err := chacha20poly1305.NewX(pk)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range v.Messages {
		ct := unhex(m.Ciphertext)
		sized := false
		for _, s := range selfSizes {
			sized = sized || len(ct) == s
		}
		if !sized || ct[0] != suiteV1 || binary.BigEndian.Uint64(ct[1:9]) != 0 {
			t.Fatalf("%s: envelope", m.Name)
		}
		padded, err := a.Open(nil, ct[9:33], ct[33:], selfAAD(accountID, unhex(m.From), 0))
		if err != nil {
			t.Fatalf("%s: does not open", m.Name)
		}
		l := int(binary.BigEndian.Uint32(padded))
		if !bytes.Equal(padded[4:4+l], unhex(m.SignedSelf)) || bytes.ContainsFunc(padded[4+l:], func(r rune) bool { return r != 0 }) {
			t.Fatalf("%s: padding", m.Name)
		}
		if !ed25519.Verify(dsks[m.From], append(ctx(ctxSelf), unhex(m.Payload)...), unhex(m.Signature)) {
			t.Fatalf("%s: signature", m.Name)
		}
	}
}
