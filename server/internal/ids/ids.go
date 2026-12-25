// Package ids handles the random 128-bit ids of accounts, devices and the
// other objects in the protocol (protocol.md section 1).
//
// On the wire an id is 16 raw bytes. In a URL it is lowercase RFC 4648
// base32 without padding: 26 characters. Only the canonical form is accepted.
package ids

import (
	"crypto/rand"
	"encoding/base32"
	"errors"
	"strings"
)

// Size is the length of an id in bytes.
const Size = 16

// TextSize is the length of an id in base32 text.
const TextSize = 26

// ID is a 128-bit random id.
type ID [Size]byte

var encoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// ErrInvalid is returned for anything that is not a well-formed id.
var ErrInvalid = errors.New("invalid id")

// New returns a fresh random id.
func New() ID {
	var id ID
	rand.Read(id[:]) // crypto/rand.Read never fails
	return id
}

// FromBytes accepts exactly 16 bytes, not all zero.
func FromBytes(b []byte) (ID, error) {
	var id ID
	if len(b) != Size {
		return id, ErrInvalid
	}
	copy(id[:], b)
	if id.IsZero() {
		return ID{}, ErrInvalid
	}
	return id, nil
}

// Parse accepts the canonical 26-character lowercase form only.
func Parse(s string) (ID, error) {
	var id ID
	if len(s) != TextSize {
		return id, ErrInvalid
	}
	var buf [Size + 1]byte
	n, err := encoding.Decode(buf[:], []byte(s))
	if err != nil || n != Size {
		return id, ErrInvalid
	}
	copy(id[:], buf[:Size])
	// The last character carries 2 unused bits; reject any form that does
	// not round-trip, so one id has exactly one spelling.
	if id.String() != s || id.IsZero() {
		return ID{}, ErrInvalid
	}
	return id, nil
}

// PrefixRange returns the lowest and the highest id whose text starts with
// prefix, and false when no id's text does.
func PrefixRange(prefix string) (from, to ID, ok bool) {
	if len(prefix) == 0 || len(prefix) > TextSize {
		return from, to, false
	}
	pad := func(id *ID, c string) bool {
		var buf [Size + 1]byte
		n, err := encoding.Decode(buf[:], []byte(prefix+strings.Repeat(c, TextSize-len(prefix))))
		copy(id[:], buf[:Size])
		return err == nil && n == Size
	}
	ok = pad(&from, "a") && pad(&to, "7")
	return from, to, ok
}

// String returns the canonical text form.
func (id ID) String() string {
	return encoding.EncodeToString(id[:])
}

// Bytes returns a copy of the id's bytes.
func (id ID) Bytes() []byte {
	b := make([]byte, Size)
	copy(b, id[:])
	return b
}

// IsZero reports whether the id is all zero bytes, which is never valid.
func (id ID) IsZero() bool {
	return id == ID{}
}
