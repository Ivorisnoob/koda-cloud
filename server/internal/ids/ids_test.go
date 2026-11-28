package ids

import (
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	for range 100 {
		id := New()
		s := id.String()
		if len(s) != TextSize {
			t.Fatalf("length %d", len(s))
		}
		got, err := Parse(s)
		if err != nil || got != id {
			t.Fatalf("round trip failed for %s: %v", s, err)
		}
	}
}

func TestRejectsNonCanonical(t *testing.T) {
	id := New()
	s := id.String()
	cases := []string{
		"",
		s[:25],
		s + "a",
		strings.ToUpper(s),
		s + "======",
		s[:25] + "1",
	}
	// Flip the unused low bits of the last character.
	last := s[25]
	idx := strings.IndexByte("abcdefghijklmnopqrstuvwxyz234567", last)
	alt := "abcdefghijklmnopqrstuvwxyz234567"[idx^1]
	cases = append(cases, s[:25]+string(alt))
	for _, c := range cases {
		if _, err := Parse(c); err == nil {
			t.Errorf("accepted %q", c)
		}
	}
}

func TestFromBytes(t *testing.T) {
	if _, err := FromBytes(make([]byte, 15)); err == nil {
		t.Fatal("accepted 15 bytes")
	}
	if _, err := FromBytes(make([]byte, 17)); err == nil {
		t.Fatal("accepted 17 bytes")
	}
	if _, err := FromBytes(make([]byte, 16)); err == nil {
		t.Fatal("accepted the zero id")
	}
	if _, err := Parse("aaaaaaaaaaaaaaaaaaaaaaaaaa"); err == nil {
		t.Fatal("parsed the zero id")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(New().String())
	f.Add("")
	f.Add("aaaaaaaaaaaaaaaaaaaaaaaaaa")
	f.Add("77777777777777777777777777")
	f.Fuzz(func(t *testing.T, s string) {
		id, err := Parse(s)
		if err != nil {
			return
		}
		if id.String() != s {
			t.Fatalf("accepted non-canonical %q", s)
		}
	})
}
