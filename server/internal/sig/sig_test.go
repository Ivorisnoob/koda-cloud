package sig

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"filippo.io/edwards25519"
)

// The eight small-order points, canonical encodings.
var smallOrder = []string{
	"0100000000000000000000000000000000000000000000000000000000000000",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"0000000000000000000000000000000000000000000000000000000000000000",
	"0000000000000000000000000000000000000000000000000000000000000080",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGoodKey(t *testing.T) {
	for range 50 {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		if err := CheckPublicKey(pub); err != nil {
			t.Fatal(err)
		}
		s := Sign(priv, ContextChainLink, []byte("hello"))
		if !Verify(pub, ContextChainLink, []byte("hello"), s) {
			t.Fatal("valid signature rejected")
		}
		if Verify(pub, ContextAuthSession, []byte("hello"), s) {
			t.Fatal("signature accepted under another context")
		}
		if Verify(pub, ContextChainLink, []byte("hellp"), s) {
			t.Fatal("signature accepted for another message")
		}
	}
}

func TestRejectsSmallOrderKeys(t *testing.T) {
	for _, h := range smallOrder {
		if err := CheckPublicKey(mustHex(t, h)); err == nil {
			t.Errorf("accepted small-order key %s", h)
		}
	}
}

func TestRejectsMixedOrderKey(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	p, err := new(edwards25519.Point).SetBytes(pub)
	if err != nil {
		t.Fatal(err)
	}
	torsion, err := new(edwards25519.Point).SetBytes(mustHex(t, smallOrder[4]))
	if err != nil {
		t.Fatal(err)
	}
	mixed := new(edwards25519.Point).Add(p, torsion)
	if err := CheckPublicKey(mixed.Bytes()); err != ErrKeyMixedOrder {
		t.Fatalf("got %v, want mixed order", err)
	}
}

func TestRejectsNonCanonicalKey(t *testing.T) {
	// y = p (non-canonical spelling of y = 0) and y = p + 1 (spelling of the
	// identity), plus the all-ones value.
	for _, h := range []string{
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	} {
		if err := CheckPublicKey(mustHex(t, h)); err == nil {
			t.Errorf("accepted non-canonical key %s", h)
		}
	}
	if err := CheckPublicKey(make([]byte, 31)); err != ErrKeySize {
		t.Error("accepted short key")
	}
}

func TestRejectsSmallOrderR(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	s := Sign(priv, ContextChainLink, []byte("m"))
	for _, h := range smallOrder {
		forged := append(mustHex(t, h), s[32:]...)
		if Verify(pub, ContextChainLink, []byte("m"), forged) {
			t.Errorf("accepted small-order R %s", h)
		}
	}
}

func TestRejectsNonCanonicalS(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	s := Sign(priv, ContextChainLink, []byte("m"))
	// S + L is the classic malleated signature.
	l := mustHex(t, "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
	forged := append([]byte(nil), s...)
	var carry uint16
	for i := 0; i < 32; i++ {
		v := uint16(forged[32+i]) + uint16(l[i]) + carry
		forged[32+i] = byte(v)
		carry = v >> 8
	}
	if Verify(pub, ContextChainLink, []byte("m"), forged) {
		t.Fatal("accepted S + L")
	}
}

func TestX25519(t *testing.T) {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if err := CheckX25519(k.PublicKey().Bytes()); err != nil {
		t.Fatal(err)
	}
	bad := []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"0900000000000000000000000000000000000000000000000000000000000080",
	}
	for _, h := range bad {
		if err := CheckX25519(mustHex(t, h)); err == nil {
			t.Errorf("accepted bad X25519 key %s", h)
		}
	}
}

func FuzzCheckPublicKey(f *testing.F) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	f.Add([]byte(pub))
	for _, h := range smallOrder {
		b, _ := hex.DecodeString(h)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if CheckPublicKey(b) != nil {
			return
		}
		if len(b) != PublicKeySize {
			t.Fatal("accepted wrong size")
		}
	})
}

func FuzzVerify(f *testing.F) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	f.Add([]byte(pub), []byte("m"), Sign(priv, ContextChainLink, []byte("m")))
	f.Fuzz(func(t *testing.T, pub, msg, s []byte) {
		Verify(pub, ContextChainLink, msg, s)
	})
}
