// Package friends holds what the server checks of the friends feature on its
// own: account cards, the hand-overs shown with them, and usernames
// (spec/v1/friends.md).
package friends

import (
	"bytes"
	"errors"

	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/sig"
	"github.com/Ivorisnoob/koda-cloud/server/internal/strictpb"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

// MaxCardSize bounds a serialized AccountCard: four byte fields and a number
// fit in 137 bytes.
const MaxCardSize = 256

// cardSchema mirrors AccountCard in proto/koda/cloud/v1/friends.proto.
var cardSchema = &strictpb.Schema{Name: "AccountCard", Fields: []strictpb.Field{
	{Num: 1, Name: "account_id", Kind: strictpb.Bytes, MaxLen: 16},
	{Num: 2, Name: "genesis_aik", Kind: strictpb.Bytes, MaxLen: 32},
	{Num: 3, Name: "axk_public", Kind: strictpb.Bytes, MaxLen: 32},
	{Num: 4, Name: "aik", Kind: strictpb.Bytes, MaxLen: 32},
	{Num: 5, Name: "chain_seq", Kind: strictpb.Uint64},
}}

var unmarshal = proto.UnmarshalOptions{RecursionLimit: strictpb.MaxDepth}

func malformed(reason string) error { return apierr.New(apierr.Malformed, reason) }

// CheckCard decodes a signed card and verifies it, as received, for an
// account whose AIK in force and link 0's AIK are given.
func CheckCard(c *cloudv1.SignedCard, account ids.ID, aik, genesis []byte) error {
	card, err := decodeCard(c.GetCard())
	if err != nil {
		return err
	}
	if !bytes.Equal(card.GetAccountId(), account[:]) {
		return malformed("card of another account")
	}
	if !bytes.Equal(card.GetGenesisAik(), genesis) {
		return malformed("card's genesis key")
	}
	if !bytes.Equal(card.GetAik(), aik) {
		return malformed("card's key is not in force")
	}
	if !sig.Verify(aik, sig.ContextAccountCard, c.GetCard(), c.GetSignature()) {
		return apierr.New(apierr.BadSignature, "card")
	}
	return nil
}

func decodeCard(b []byte) (*cloudv1.AccountCard, error) {
	if len(b) == 0 || len(b) > MaxCardSize {
		return nil, malformed("card size")
	}
	if err := strictpb.Validate(b, cardSchema); err != nil {
		return nil, malformed(err.Error())
	}
	var c cloudv1.AccountCard
	if err := unmarshal.Unmarshal(b, &c); err != nil {
		return nil, malformed("card")
	}
	if len(c.GetAccountId()) != ids.Size || len(c.GetGenesisAik()) != sig.PublicKeySize || len(c.GetAik()) != sig.PublicKeySize {
		return nil, malformed("card field size")
	}
	if err := sig.CheckX25519(c.GetAxkPublic()); err != nil {
		return nil, malformed("card's exchange key")
	}
	return &c, nil
}

// errHandovers means the stored chain does not lead to the card's key, which
// only a damaged database or a bug can cause.
var errHandovers = errors.New("friends: hand-overs do not lead to the card's key")

// Removal is a stored removal link.
type Removal struct {
	Seq     uint64
	Payload []byte
}

// Handovers builds the hand-overs a card is answered with from the account's
// removals, in chain order. The run starts at the card's genesis key and
// ends at the key the card is signed with.
func Handovers(card []byte, removals []Removal) ([]*cloudv1.Handover, error) {
	c, err := decodeCard(card)
	if err != nil {
		return nil, err
	}
	out := make([]*cloudv1.Handover, 0, len(removals))
	key := c.GetGenesisAik()
	for _, r := range removals {
		if bytes.Equal(key, c.GetAik()) {
			break // removals written since the card was read
		}
		var p cloudv1.ChainLinkPayload
		if err := unmarshal.Unmarshal(r.Payload, &p); err != nil {
			return nil, err
		}
		rd := p.GetRemoveDevice()
		if rd == nil {
			return nil, errHandovers
		}
		out = append(out, &cloudv1.Handover{
			Seq: r.Seq, PrevHash: p.GetPrevHash(), OldAik: key, NewAik: rd.GetNewAikPublic(),
			HandoverSignature: rd.GetHandoverSignature(), PossessionSignature: rd.GetPossessionSignature(),
		})
		key = rd.GetNewAikPublic()
	}
	if !bytes.Equal(key, c.GetAik()) {
		return nil, errHandovers
	}
	return out, nil
}
