package gen

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf8"

	"golang.org/x/crypto/chacha20poly1305"
)

var labelsPath = filepath.Join("..", "vectors", "v1", "labels.json")

// TestLabelVectors checks spec/vectors/v1/labels.json against the
// generator, or rewrites it with -update.
func TestLabelVectors(t *testing.T) {
	out := encode(t, BuildLabels())
	if *update {
		if err := os.WriteFile(labelsPath, out, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	stored, err := os.ReadFile(labelsPath)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if !bytes.Equal(bytes.ReplaceAll(stored, []byte("\r\n"), []byte("\n")), out) {
		t.Fatalf("%s is out of date; run go test ./... -update in spec/gen", labelsPath)
	}
}

// readLabel follows spec/v1/chain.md, "Labels", written from the spec, for
// a reader holding the ARKs in arks.
func readLabel(arks map[uint64][]byte, accountID, deviceID, sealed []byte) (name, platform string, err error) {
	if len(sealed) != labelSize || sealed[0] != suiteV1 {
		return "", "", errors.New("size or suite")
	}
	epoch := binary.BigEndian.Uint64(sealed[1:9])
	ark, ok := arks[epoch]
	if !ok {
		return "", "", errors.New("no ARK for the epoch")
	}
	a, _ := chacha20poly1305.NewX(labelKey(ark, accountID, epoch))
	plain, err := a.Open(nil, sealed[9:33], sealed[33:], labelAAD(accountID, deviceID))
	if err != nil {
		return "", "", errors.New("does not open")
	}
	n := int(plain[0])
	if 1+n > len(plain) {
		return "", "", errors.New("length")
	}
	for _, b := range plain[1+n:] {
		if b != 0 {
			return "", "", errors.New("padding")
		}
	}
	d, err := strict(plain[1:1+n], map[int]int{1: 2, 2: 2})
	if err != nil {
		return "", "", err
	}
	name, platform = string(d.b(1)), string(d.b(2))
	if len(name) < 1 || len(name) > 64 || len(platform) > 32 || !utf8.ValidString(name) || !utf8.ValidString(platform) {
		return "", "", errors.New("name or platform")
	}
	return name, platform, nil
}

func TestLabelReader(t *testing.T) {
	v := BuildLabels()
	arks := map[uint64][]byte{0: mustHex(t, v.ARK)}
	account, device := mustHex(t, v.AccountID), mustHex(t, v.DeviceID)
	name, platform, err := readLabel(arks, account, device, mustHex(t, v.Sealed))
	if err != nil || name != v.Name || platform != v.Platform {
		t.Fatalf("got %q %q %v", name, platform, err)
	}
	if len(mustHex(t, v.Sealed)) != labelSize {
		t.Fatalf("size %d", len(mustHex(t, v.Sealed)))
	}
	for _, r := range v.Rejects {
		if _, _, err := readLabel(arks, account, device, mustHex(t, r.Sealed)); err == nil {
			t.Errorf("%s: read", r.Name)
		}
	}
}
