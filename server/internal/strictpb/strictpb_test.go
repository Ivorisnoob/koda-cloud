package strictpb

import (
	"errors"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

var inner = &Schema{Name: "Inner", Fields: []Field{
	{Num: 1, Name: "a", Kind: Bytes, MaxLen: 4},
}}

var outer = &Schema{Name: "Outer", Fields: []Field{
	{Num: 1, Name: "v32", Kind: Uint32},
	{Num: 2, Name: "v64", Kind: Uint64},
	{Num: 3, Name: "flag", Kind: Bool},
	{Num: 4, Name: "raw", Kind: Bytes, MaxLen: 8, Sub: inner},
	{Num: 10, Name: "x", Kind: Message, Oneof: "body", Sub: inner},
	{Num: 11, Name: "y", Kind: Message, Oneof: "body", Sub: inner},
	{Num: 12, Name: "neg", Kind: Int64},
}}

func tag(b []byte, n protowire.Number, t protowire.Type) []byte {
	return protowire.AppendTag(b, n, t)
}

func varint(n protowire.Number, v uint64) []byte {
	return protowire.AppendVarint(tag(nil, n, protowire.VarintType), v)
}

func bytesField(n protowire.Number, v []byte) []byte {
	return protowire.AppendBytes(tag(nil, n, protowire.BytesType), v)
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func TestAccepts(t *testing.T) {
	ok := [][]byte{
		nil,
		varint(1, 7),
		cat(varint(2, 1<<40), varint(1, 7)), // any order
		varint(1, 0),                        // explicit default
		cat(bytesField(4, bytesField(1, []byte("ab"))), bytesField(10, bytesField(1, []byte("x")))),
		varint(12, ^uint64(0)), // int64 -1 is a 10-byte varint
		varint(3, 1),
	}
	for i, b := range ok {
		if err := Validate(b, outer); err != nil {
			t.Errorf("case %d: %v", i, err)
		}
	}
}

func TestRejects(t *testing.T) {
	overlongVarint := append(tag(nil, 1, protowire.VarintType), 0x81, 0x00)
	overlongTag := append([]byte{0x88, 0x00}, 0x01) // field 1 varint, tag padded
	overlongLen := append(tag(nil, 4, protowire.BytesType), 0x80, 0x00)
	bad := map[string][]byte{
		"duplicate scalar":  cat(varint(1, 1), varint(1, 2)),
		"duplicate message": cat(bytesField(10, nil), bytesField(10, nil)),
		"two oneof arms":    cat(bytesField(10, nil), bytesField(11, nil)),
		"unknown field":     varint(9, 1),
		"wrong wire type":   bytesField(1, []byte{1}),
		"uint32 overflow":   varint(1, 1<<32),
		"bool out of range": varint(3, 2),
		"overlong varint":   overlongVarint,
		"overlong tag":      overlongTag,
		"overlong length":   overlongLen,
		"too long bytes":    bytesField(4, make([]byte, 9)),
		"bad nested bytes":  bytesField(4, varint(1, 1)),
		"nested duplicate":  bytesField(10, cat(bytesField(1, nil), bytesField(1, nil))),
		"nested too long":   bytesField(10, bytesField(1, make([]byte, 5))),
		"truncated":         append(tag(nil, 4, protowire.BytesType), 5, 1),
		"fixed64 wire type": protowire.AppendFixed64(tag(nil, 2, protowire.Fixed64Type), 1),
		"group wire type":   tag(nil, 2, protowire.StartGroupType),
		"field zero":        {0x00, 0x01},
		"truncated varint":  {0x08, 0x80},
	}
	for name, b := range bad {
		if err := Validate(b, outer); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestDepth(t *testing.T) {
	self := &Schema{Name: "Self"}
	self.Fields = []Field{{Num: 1, Name: "child", Kind: Message, Sub: self}}
	var b []byte
	for range MaxDepth - 1 {
		b = bytesField(1, b)
	}
	if err := Validate(b, self); err != nil {
		t.Fatalf("depth %d rejected: %v", MaxDepth, err)
	}
	if err := Validate(bytesField(1, b), self); err == nil {
		t.Fatal("excess depth accepted")
	}
}

func TestOneofSet(t *testing.T) {
	if OneofSet(varint(1, 1), outer, "body") {
		t.Fatal("reported arm when none set")
	}
	if !OneofSet(cat(varint(1, 1), bytesField(11, nil)), outer, "body") {
		t.Fatal("missed arm")
	}
}

func FuzzValidate(f *testing.F) {
	f.Add(cat(varint(1, 7), bytesField(10, bytesField(1, []byte("x")))))
	f.Add([]byte{0x08, 0x80})
	f.Fuzz(func(t *testing.T, b []byte) {
		if Validate(b, outer) != nil {
			return
		}
		// Anything accepted must be decodable field by field.
		for len(b) > 0 {
			num, typ, n := protowire.ConsumeTag(b)
			if n < 0 {
				t.Fatal("accepted bad tag")
			}
			b = b[n:]
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				t.Fatal("accepted bad value")
			}
			b = b[m:]
		}
	})
}
