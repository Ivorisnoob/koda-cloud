package friends

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain/chaintest"
	"github.com/Ivorisnoob/koda-cloud/server/internal/sig"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

func cardOf(a *chaintest.Account, genesis []byte) *cloudv1.AccountCard {
	return &cloudv1.AccountCard{AccountId: a.ID.Bytes(), GenesisAik: genesis, AxkPublic: chaintest.X25519Key("axk").PublicKey().Bytes(), Aik: a.AIKPublic(), ChainSeq: a.Seq}
}

func signed(b []byte, key ed25519.PrivateKey) *cloudv1.SignedCard {
	return &cloudv1.SignedCard{Card: b, Signature: sig.Sign(key, sig.ContextAccountCard, b)}
}

// The card is read strictly and as received: bytes that decode to the same
// card but are not its one encoding are refused, signed or not.
func TestCardIsStrict(t *testing.T) {
	a, _ := chaintest.NewAccount("card", chaintest.NewDevice("card"))
	b := chaintest.Marshal(cardOf(a, a.AIKPublic()))
	if err := CheckCard(signed(b, a.AIK), a.ID, a.AIKPublic(), a.AIKPublic()); err != nil {
		t.Fatal(err)
	}
	short := cardOf(a, a.AIKPublic())
	short.AccountId = short.AccountId[:8]
	for name, bad := range map[string][]byte{
		"nothing":            nil,
		"an unknown field":   append(bytes.Clone(b), 0x30, 1),
		"a repeated field":   append(bytes.Clone(b), b[:18]...),
		"a short account id": chaintest.Marshal(short),
		"too much":           make([]byte, MaxCardSize+1),
	} {
		if err := CheckCard(signed(bad, a.AIK), a.ID, a.AIKPublic(), a.AIKPublic()); apierr.CodeOf(err) != apierr.Malformed {
			t.Errorf("a card with %s: %v", name, err)
		}
	}
	// A signature for another purpose is not a card's.
	c := &cloudv1.SignedCard{Card: b, Signature: sig.Sign(a.AIK, sig.ContextChainLink, b)}
	if err := CheckCard(c, a.ID, a.AIKPublic(), a.AIKPublic()); apierr.CodeOf(err) != apierr.BadSignature {
		t.Errorf("a signature from another context: %v", err)
	}
}

func TestHandovers(t *testing.T) {
	a, _ := chaintest.NewAccount("hand", chaintest.NewDevice("hand"))
	genesis := a.AIKPublic()
	first := chaintest.Marshal(cardOf(a, genesis))
	var removals []Removal
	for _, label := range []string{"x", "y"} {
		d := chaintest.NewDevice(label)
		a.Add(d)
		l := a.Remove(d)
		removals = append(removals, Removal{Seq: a.Seq, Payload: l.SignedPayload})
	}
	latest := chaintest.Marshal(cardOf(a, genesis))
	got, err := Handovers(latest, removals)
	if err != nil || len(got) != 2 || got[0].Seq != 2 || !bytes.Equal(got[0].OldAik, genesis) ||
		!bytes.Equal(got[1].OldAik, got[0].NewAik) || !bytes.Equal(got[1].NewAik, a.AIKPublic()) {
		t.Fatalf("%v, %v", got, err)
	}
	// Removals stored after the card was read are left out.
	if got, err := Handovers(first, removals); err != nil || len(got) != 0 {
		t.Fatalf("a card from before: %v, %v", got, err)
	}
	if _, err := Handovers(latest, removals[:1]); err == nil {
		t.Fatal("a run that does not reach the card's key passed")
	}
}

func TestReservedNamesAreValid(t *testing.T) {
	for name := range reserved {
		if !ValidUsername(name) {
			t.Errorf("%q cannot be asked for, so it need not be reserved", name)
		}
	}
}

func FuzzCheckCard(f *testing.F) {
	a, _ := chaintest.NewAccount("fuzz", chaintest.NewDevice("fuzz"))
	good := chaintest.Marshal(cardOf(a, a.AIKPublic()))
	f.Add(good)
	f.Add([]byte{0x0a, 0x10})
	f.Fuzz(func(t *testing.T, b []byte) {
		if err := CheckCard(signed(b, a.AIK), a.ID, a.AIKPublic(), a.AIKPublic()); err != nil {
			return
		}
		// What passes is the one encoding of a card.
		var c cloudv1.AccountCard
		if err := proto.Unmarshal(b, &c); err != nil || !bytes.Equal(chaintest.Marshal(&c), b) {
			t.Fatalf("accepted %x", b)
		}
	})
}

func FuzzHandovers(f *testing.F) {
	a, _ := chaintest.NewAccount("fuzz", chaintest.NewDevice("fuzz"))
	genesis, d := a.AIKPublic(), chaintest.NewDevice("d")
	add := a.Add(d)
	rm := a.Remove(d)
	card := chaintest.Marshal(cardOf(a, genesis))
	f.Add(card, rm.SignedPayload)
	f.Add(card, add.SignedPayload)
	f.Fuzz(func(t *testing.T, card, payload []byte) {
		Handovers(card, []Removal{{Seq: 1, Payload: payload}})
	})
}

func FuzzValidUsername(f *testing.F) {
	for _, s := range []string{"anna_1", "ab", "1abc", "Anna", "anna\n", strings.Repeat("a", 21)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if ValidUsername(s) && (len(s) < 3 || len(s) > 20 || strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" || !strings.Contains("abcdefghijklmnopqrstuvwxyz", s[:1])) {
			t.Fatalf("accepted %q", s)
		}
	})
}
