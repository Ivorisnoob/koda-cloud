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

var recoveryPath = filepath.Join("..", "vectors", "v1", "recovery.json")

// TestRecoveryVectors checks spec/vectors/v1/recovery.json against the
// generator, or rewrites it with -update. Sealed values are randomized:
// each stored one must open to exactly the bundle the generator builds.
func TestRecoveryVectors(t *testing.T) {
	if *update {
		cryptotest.SetGlobalRandom(t, 3)
		if err := os.WriteFile(recoveryPath, encode(t, BuildRecovery(freshSeal)), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	stored, err := os.ReadFile(recoveryPath)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	var file RecoveryVectors
	if err := json.Unmarshal(stored, &file); err != nil {
		t.Fatal(err)
	}
	sealed := [][]byte{mustHex(t, file.Wrapped)}
	for _, r := range file.Rejects {
		sealed = append(sealed, mustHex(t, r.Wrapped))
	}
	rxk, err := ecdh.X25519().NewPrivateKey(mustHex(t, file.Words[2].RXKPrivate))
	if err != nil {
		t.Fatal(err)
	}
	next := 0
	reuse := func(_ *ecdh.PublicKey, info string, aad, plaintext []byte) []byte {
		s := sealed[next]
		next++
		got, err := openSealed(rxk, info, aad, s)
		if err != nil || !bytes.Equal(got, plaintext) {
			t.Fatalf("stored sealed value %d does not open to the generator's bundle: %v", next-1, err)
		}
		return s
	}
	if want := encode(t, BuildRecovery(reuse)); !bytes.Equal(bytes.ReplaceAll(stored, []byte("\r\n"), []byte("\n")), want) {
		t.Fatalf("%s is out of date; run go test ./... -update in spec/gen", recoveryPath)
	}
}

// The words of BIP-39's own vectors.
func TestRecoveryWordsAreBIP39s(t *testing.T) {
	v := BuildRecovery(freshSeal)
	if got := v.Words[0].Words; got != "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art" {
		t.Fatalf("zeros: %s", got)
	}
	if got := v.Words[1].Words; got != "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title" {
		t.Fatalf("sevens: %s", got)
	}
	// recovery.md fixes the list's SHA-256.
	if v.WordListSHA256 != "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda" {
		t.Fatalf("word list %s", v.WordListSHA256)
	}
}
