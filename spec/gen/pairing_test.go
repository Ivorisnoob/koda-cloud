package gen

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"testing/cryptotest"
)

var update = flag.Bool("update", false, "rewrite spec/vectors/v1/pairing.json")

var pairingPath = filepath.Join("..", "vectors", "v1", "pairing.json")

func encode(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

// TestPairingVectors checks spec/vectors/v1/pairing.json against the
// generator, or rewrites it with -update.
func TestPairingVectors(t *testing.T) {
	if *update {
		// Deterministic HPKE ephemeral key, so a rewrite with no other
		// change leaves the file as it was.
		cryptotest.SetGlobalRandom(t, 1)
		out := encode(t, BuildPairing(freshSeal))
		if err := os.WriteFile(pairingPath, out, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	stored, err := os.ReadFile(pairingPath)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	var file PairingVectors
	if err := json.Unmarshal(stored, &file); err != nil {
		t.Fatal(err)
	}
	// Each stored sealed value, picked by its associated data, must open
	// under the suite to exactly the plaintext the generator builds;
	// everything else must match byte for byte.
	sealedByAAD := map[string][]byte{
		file.SecretsAAD: mustHex(t, file.SealedSecrets),
		file.OtherAAD:   mustHex(t, file.SealedOther),
	}
	reuse := func(recipient *ecdh.PublicKey, info string, aad, plaintext []byte) []byte {
		eN, err := ecdh.X25519().NewPrivateKey(mustHex(t, file.ENPrivate))
		if err != nil || !bytes.Equal(eN.PublicKey().Bytes(), recipient.Bytes()) {
			t.Fatalf("e_N in the file does not match the generator")
		}
		sealed, ok := sealedByAAD[hex.EncodeToString(aad)]
		if !ok {
			t.Fatalf("no stored sealed value for associated data %x", aad)
		}
		got, err := openSealed(eN, info, aad, sealed)
		if err != nil {
			t.Fatalf("stored sealed_secrets do not open: %v", err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("stored sealed_secrets open to other secrets")
		}
		return sealed
	}
	if want := encode(t, BuildPairing(reuse)); !bytes.Equal(bytes.ReplaceAll(stored, []byte("\r\n"), []byte("\n")), want) {
		t.Fatalf("%s is out of date; run go test ./... -update in spec/gen", pairingPath)
	}
}

// TestSealedSecretsBound checks the sealed secrets fail to open under any
// other associated data or info, so the vector exercises both.
func TestSealedSecretsBound(t *testing.T) {
	v := BuildPairing(freshSeal)
	eN, _ := ecdh.X25519().NewPrivateKey(mustHex(t, v.ENPrivate))
	sealed := mustHex(t, v.SealedSecrets)
	aad := mustHex(t, v.SecretsAAD)
	if _, err := openSealed(eN, v.SecretsInfo, aad, sealed); err != nil {
		t.Fatal(err)
	}
	other := append([]byte{}, aad...)
	other[0] ^= 1
	if _, err := openSealed(eN, v.SecretsInfo, other, sealed); err == nil {
		t.Fatal("opened under other associated data")
	}
	if _, err := openSealed(eN, "koda-cloud/v1/other", aad, sealed); err == nil {
		t.Fatal("opened under other info")
	}
	// The reject case's secrets open only under the other mailbox's data,
	// so a receiver that checks confirm and then opens with its own
	// mailbox's data refuses them.
	sealedOther := mustHex(t, v.SealedOther)
	if _, err := openSealed(eN, v.SecretsInfo, aad, sealedOther); err == nil {
		t.Fatal("secrets sealed for another mailbox opened here")
	}
	if _, err := openSealed(eN, v.SecretsInfo, mustHex(t, v.OtherAAD), sealedOther); err != nil {
		t.Fatalf("secrets sealed for another mailbox do not open there: %v", err)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
