// Package strictpb validates the wire bytes of signed protobuf payloads
// against a declared schema before they are decoded, so that every
// implementation (Go here, Rust in core/) gives one meaning to one byte string.
//
// Ordinary protobuf decoding is lenient in ways that are harmless for
// unsigned messages but not for signed ones: a field may appear twice (last
// one wins), two arms of a oneof may both appear, varints may be overlong,
// integers are silently truncated, and unknown fields are kept. A signed
// payload passes this package only if none of that happens. The rules are in
// spec/v1/encoding.md:
//
//   - every field number is declared in the schema, with its wire type;
//   - every field appears at most once (signed schemas have no repeated fields);
//   - at most one arm of each oneof appears;
//   - tags, lengths and varint values use the minimal encoding;
//   - uint32 values fit in 32 bits and bool values are 0 or 1;
//   - byte lengths are within the declared maximum;
//   - nested messages, including messages carried inside a bytes field, follow
//     the same rules, to a bounded depth.
//
// Fields may appear in any order, and a field set to its default value may be
// present or absent; both decoders read those the same way.
package strictpb

import (
	"errors"
	"fmt"
	"math"

	"google.golang.org/protobuf/encoding/protowire"
)

// Kind is the declared type of a field.
type Kind int

const (
	Uint32 Kind = iota + 1
	Uint64
	Int64
	Bool
	Bytes   // bytes or string; if Sub is set, the bytes must be a valid Sub message
	Message // an embedded message, validated against Sub
)

// Field declares one field.
type Field struct {
	Num    protowire.Number
	Name   string
	Kind   Kind
	MaxLen int     // for Bytes and Message: the largest allowed length
	Oneof  string  // the oneof group this field belongs to, if any
	Sub    *Schema // for Message, and optionally for Bytes
}

// Schema declares a message.
type Schema struct {
	Name   string
	Fields []Field
}

// MaxDepth bounds message nesting, counting the top level as 1.
const MaxDepth = 8

// ErrInvalid wraps every validation failure.
var ErrInvalid = errors.New("strictpb: invalid encoding")

func fail(s *Schema, format string, args ...any) error {
	return fmt.Errorf("%w: %s: %s", ErrInvalid, s.Name, fmt.Sprintf(format, args...))
}

// Validate checks b against s.
func Validate(b []byte, s *Schema) error {
	return validate(b, s, 1)
}

func (s *Schema) field(n protowire.Number) *Field {
	for i := range s.Fields {
		if s.Fields[i].Num == n {
			return &s.Fields[i]
		}
	}
	return nil
}

func validate(b []byte, s *Schema, depth int) error {
	if depth > MaxDepth {
		return fail(s, "nested too deeply")
	}
	// Signed schemas are small; a fixed-size record of what was seen avoids
	// allocating per field.
	var seen [64]bool
	var oneofs [8]string
	nOneofs := 0
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return fail(s, "bad tag")
		}
		if n != protowire.SizeTag(num) {
			return fail(s, "overlong tag")
		}
		b = b[n:]
		idx := -1
		for i := range s.Fields {
			if s.Fields[i].Num == num {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fail(s, "unknown field %d", num)
		}
		f := &s.Fields[idx]
		if idx >= len(seen) {
			return fail(s, "schema too large")
		}
		if seen[idx] {
			return fail(s, "field %s repeated", f.Name)
		}
		seen[idx] = true
		if f.Oneof != "" {
			for i := 0; i < nOneofs; i++ {
				if oneofs[i] == f.Oneof {
					return fail(s, "two arms of oneof %s", f.Oneof)
				}
			}
			if nOneofs == len(oneofs) {
				return fail(s, "too many oneofs")
			}
			oneofs[nOneofs] = f.Oneof
			nOneofs++
		}
		switch f.Kind {
		case Uint32, Uint64, Int64, Bool:
			if typ != protowire.VarintType {
				return fail(s, "field %s: wrong wire type", f.Name)
			}
			v, n := protowire.ConsumeVarint(b)
			if n < 0 {
				return fail(s, "field %s: bad varint", f.Name)
			}
			if n != protowire.SizeVarint(v) {
				return fail(s, "field %s: overlong varint", f.Name)
			}
			switch f.Kind {
			case Uint32:
				if v > math.MaxUint32 {
					return fail(s, "field %s: out of range", f.Name)
				}
			case Bool:
				if v > 1 {
					return fail(s, "field %s: bool out of range", f.Name)
				}
			}
			b = b[n:]
		case Bytes, Message:
			if typ != protowire.BytesType {
				return fail(s, "field %s: wrong wire type", f.Name)
			}
			l, n := protowire.ConsumeVarint(b)
			if n < 0 {
				return fail(s, "field %s: bad length", f.Name)
			}
			if n != protowire.SizeVarint(l) {
				return fail(s, "field %s: overlong length", f.Name)
			}
			b = b[n:]
			if l > uint64(len(b)) {
				return fail(s, "field %s: truncated", f.Name)
			}
			if f.MaxLen > 0 && l > uint64(f.MaxLen) {
				return fail(s, "field %s: too long", f.Name)
			}
			v := b[:l]
			b = b[l:]
			if f.Sub != nil {
				if err := validate(v, f.Sub, depth+1); err != nil {
					return err
				}
			} else if f.Kind == Message {
				return fail(s, "field %s: message without schema", f.Name)
			}
		default:
			return fail(s, "field %s: bad schema kind", f.Name)
		}
	}
	return nil
}

// OneofSet reports whether b, already validated against s, contains an arm of
// the named oneof. Callers use it to require exactly one arm.
func OneofSet(b []byte, s *Schema, oneof string) bool {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return false
		}
		b = b[n:]
		if f := s.field(num); f != nil && f.Oneof == oneof {
			return true
		}
		m := protowire.ConsumeFieldValue(num, typ, b)
		if m < 0 {
			return false
		}
		b = b[m:]
	}
	return false
}
