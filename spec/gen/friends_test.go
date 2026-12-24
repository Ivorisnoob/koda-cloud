package gen

import (
	"bytes"
	"crypto/ecdh"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"testing/cryptotest"
)

var friendsPath = filepath.Join("..", "vectors", "v1", "friends.json")

// TestFriendVectors checks spec/vectors/v1/friends.json against the
// generator, or rewrites it with -update, as TestKeyVectors does: sealing is
// randomized, so each stored value must open to the generator's plaintext.
func TestFriendVectors(t *testing.T) {
	if *update {
		cryptotest.SetGlobalRandom(t, 5)
		if err := os.WriteFile(friendsPath, encode(t, BuildFriends(freshSeal)), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	stored, err := os.ReadFile(friendsPath)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	var file FriendVectors
	if err := json.Unmarshal(stored, &file); err != nil {
		t.Fatal(err)
	}
	sealed := [][]byte{mustHex(t, file.Hello.Sealed), mustHex(t, file.Letter.Sealed)}
	for _, r := range file.Rejects {
		sealed = append(sealed, mustHex(t, r.Sealed))
	}
	privates := map[string]*ecdh.PrivateKey{}
	for _, private := range []string{file.To.AXKPrivate, file.To.Device.DXKPrivate} {
		k, err := ecdh.X25519().NewPrivateKey(mustHex(t, private))
		if err != nil {
			t.Fatal(err)
		}
		privates[string(k.PublicKey().Bytes())] = k
	}
	next := 0
	reuse := func(recipient *ecdh.PublicKey, info string, aad, plaintext []byte) []byte {
		if next >= len(sealed) {
			t.Fatal("the generator seals more values than the file holds")
		}
		s := sealed[next]
		next++
		k, ok := privates[string(recipient.Bytes())]
		if !ok {
			t.Fatal("sealed to a key the file does not have")
		}
		got, err := openSealed(k, info, aad, s)
		if err != nil || !bytes.Equal(got, plaintext) {
			t.Fatalf("stored sealed value %d does not open to the generator's plaintext: %v", next-1, err)
		}
		return s
	}
	if want := encode(t, BuildFriends(reuse)); !bytes.Equal(bytes.ReplaceAll(stored, []byte("\r\n"), []byte("\n")), want) {
		t.Fatalf("%s is out of date; run go test ./... -update in spec/gen", friendsPath)
	}
}
