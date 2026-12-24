// Package sig holds the signature profile of protocol v1: Ed25519 with
// domain-separated contexts, strict public-key and signature checks, and the
// X25519 public-key check for device exchange keys.
//
// The server uses signatures for authentication only (CLAUDE.md invariant 1).
// Nothing here decrypts anything.
//
// The rules (spec/v1/signatures.md):
//   - A signature is over context || 0x00 || message.
//   - Ed25519 public keys (AIK, DSK, recovery key) must be a canonical
//     encoding of a point of prime order: not small order, not mixed order.
//   - A signature's R must be canonical and not of small order; S < L
//     (crypto/ed25519 enforces S < L and compares R by encoding). The
//     verification equation is the cofactorless one of crypto/ed25519.
//   - X25519 public keys (DXK) must have the top bit clear, be < p, and not
//     be of low order.
package sig

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"errors"

	"filippo.io/edwards25519"
)

// Contexts. Every signed thing has its own; none is a prefix of another
// because each is followed by 0x00.
const (
	ContextChainLink     = "koda-cloud/v1/chain-link"
	ContextDeviceBinding = "koda-cloud/v1/device-binding"
	ContextAuthSession   = "koda-cloud/v1/auth-session"
	ContextRegistration  = "koda-cloud/v1/registration"
	// The outgoing AIK's and the new AIK's signatures over an AIK
	// hand-over statement (spec/v1/chain.md).
	ContextAIKHandover   = "koda-cloud/v1/aik-handover"
	ContextAIKPossession = "koda-cloud/v1/aik-possession"
	// Recovery and account deletion (spec/v1/recovery.md): the recovery
	// signing key answering a recovery challenge, the AIK authorizing a new
	// recovery key, and a device's DSK confirming its account's deletion.
	ContextRecoverySession = "koda-cloud/v1/recovery-session"
	ContextRecoveryReplace = "koda-cloud/v1/recovery-replace"
	ContextAccountDelete   = "koda-cloud/v1/account-delete"
	// An account's card (spec/v1/friends.md), signed by the AIK in force.
	ContextAccountCard = "koda-cloud/v1/account-card"
)

// Sizes.
const (
	PublicKeySize = ed25519.PublicKeySize
	SignatureSize = ed25519.SignatureSize
	X25519Size    = 32
)

var (
	ErrKeySize       = errors.New("public key has the wrong size")
	ErrKeyEncoding   = errors.New("public key is not a canonical point encoding")
	ErrKeySmallOrder = errors.New("public key has small order")
	ErrKeyMixedOrder = errors.New("public key is not in the prime-order subgroup")
)

// canonicalField reports whether b (32 bytes, little endian, top bit ignored)
// encodes a field element below p = 2^255 - 19.
func canonicalField(b []byte) bool {
	// Values >= p with the top bit cleared are p .. 2^255-1: byte 31 is 0x7f,
	// bytes 1..30 are 0xff, and byte 0 is >= 0xed.
	if b[31]&0x7f != 0x7f {
		return true
	}
	for i := 30; i >= 1; i-- {
		if b[i] != 0xff {
			return true
		}
	}
	return b[0] < 0xed
}

var (
	identity = edwards25519.NewIdentityPoint()
	minusOne = func() *edwards25519.Scalar {
		one, _ := edwards25519.NewScalar().SetCanonicalBytes(append([]byte{1}, make([]byte, 31)...))
		return edwards25519.NewScalar().Negate(one)
	}()
)

// decodePoint decodes a canonical Edwards point and rejects small order.
func decodePoint(b []byte) (*edwards25519.Point, error) {
	if len(b) != PublicKeySize {
		return nil, ErrKeySize
	}
	if !canonicalField(b) {
		return nil, ErrKeyEncoding
	}
	p, err := new(edwards25519.Point).SetBytes(b)
	if err != nil {
		return nil, ErrKeyEncoding
	}
	// x = 0 with the sign bit set is a non-canonical spelling; the only such
	// points (y = 1 and y = -1) are of small order and fall out below, but
	// check the round trip so every accepted key has one encoding.
	if string(p.Bytes()) != string(b) {
		return nil, ErrKeyEncoding
	}
	if new(edwards25519.Point).MultByCofactor(p).Equal(identity) == 1 {
		return nil, ErrKeySmallOrder
	}
	return p, nil
}

// CheckPublicKey enforces the v1 profile for an Ed25519 public key.
func CheckPublicKey(b []byte) error {
	p, err := decodePoint(b)
	if err != nil {
		return err
	}
	// p is in the prime-order subgroup iff [L]p = identity, and
	// [L]p = [L-1]p + p.
	q := new(edwards25519.Point).ScalarMult(minusOne, p)
	q.Add(q, p)
	if q.Equal(identity) != 1 {
		return ErrKeyMixedOrder
	}
	return nil
}

// Verify checks sig over context || 0x00 || msg under pub. pub must already
// have passed CheckPublicKey; Verify checks it again, so a caller cannot
// forget.
func Verify(pub []byte, context string, msg, signature []byte) bool {
	if len(signature) != SignatureSize {
		return false
	}
	if CheckPublicKey(pub) != nil {
		return false
	}
	if _, err := decodePoint(signature[:32]); err != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), Message(context, msg), signature)
}

// Sign signs context || 0x00 || msg. Used by tests and vector generation;
// the server itself holds no signing key.
func Sign(priv ed25519.PrivateKey, context string, msg []byte) []byte {
	return ed25519.Sign(priv, Message(context, msg))
}

// Message returns context || 0x00 || msg.
func Message(context string, msg []byte) []byte {
	out := make([]byte, 0, len(context)+1+len(msg))
	out = append(out, context...)
	out = append(out, 0)
	return append(out, msg...)
}

// probe is a fixed X25519 private key used only to test a peer key for low
// order: crypto/ecdh refuses an all-zero shared secret, which is exactly the
// low-order case. It is not secret and protects nothing.
var probe = func() *ecdh.PrivateKey {
	k, err := ecdh.X25519().NewPrivateKey([]byte("koda-cloud/v1 x25519 key check!!"))
	if err != nil {
		panic(err)
	}
	return k
}()

// CheckX25519 enforces the v1 profile for an X25519 public key.
func CheckX25519(b []byte) error {
	if len(b) != X25519Size {
		return ErrKeySize
	}
	if b[31]&0x80 != 0 || !canonicalField(b) {
		return ErrKeyEncoding
	}
	pub, err := ecdh.X25519().NewPublicKey(b)
	if err != nil {
		return ErrKeyEncoding
	}
	if _, err := probe.ECDH(pub); err != nil {
		return ErrKeySmallOrder
	}
	return nil
}
