package syncstore

import (
	"math"
	"strconv"
	"testing"
)

func TestCursor(t *testing.T) {
	for _, good := range []int64{0, 1, 42, math.MaxInt64} {
		s := FormatCursor(good)
		if v, ok := ParseCursor(s); !ok || v != good {
			t.Errorf("round trip %d: %d %v", good, v, ok)
		}
	}
	if v, ok := ParseCursor(""); !ok || v != 0 {
		t.Error("empty cursor is the start")
	}
	for _, bad := range []string{"-1", "+1", "01", "00", " 1", "1 ", "x", "1.0", "9223372036854775808", "99999999999999999999"} {
		if _, ok := ParseCursor(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestCollections(t *testing.T) {
	if len(Collections) != 12 {
		t.Fatalf("%d collections", len(Collections))
	}
	for _, c := range Collections {
		if !ValidCollection(c) {
			t.Errorf("%s", c)
		}
	}
	for _, c := range []string{"", "Likes", "likes ", "passwords"} {
		if ValidCollection(c) {
			t.Errorf("accepted %q", c)
		}
	}
}

func FuzzParseCursor(f *testing.F) {
	f.Add("0")
	f.Add("9223372036854775807")
	f.Fuzz(func(t *testing.T, s string) {
		v, ok := ParseCursor(s)
		if ok && s != "" && strconv.FormatInt(v, 10) != s {
			t.Fatalf("%q parsed as %d", s, v)
		}
	})
}
