package gen

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// Labels of spec/v1/friends.md.
const (
	ctxAccountCard = "koda-cloud/v1/account-card" // signature context
	ctxFriendHello = "koda-cloud/v1/friend-hello" // signature context, HPKE info
	ctxLetter      = "koda-cloud/v1/letter"       // signature context, HPKE info
	ctxFriendPrint = "koda-cloud/v1/friend-fingerprint"
	ctxSafetyCode  = "koda-cloud/v1/safety-code"
	infoSafety     = "koda-cloud/v1/safety-digits"
	infoInviteTok  = "koda-cloud/v1/invite-token"
	ctxInviteProof = "koda-cloud/v1/invite-proof" // HKDF info, HMAC context

	blendSongs     = 50
	blendPerArtist = 3
)

// padFriend pads a signed hello or letter: its length, itself, zeros.
func padFriend(signed []byte) []byte {
	need := len(signed) + 4
	for _, size := range []int{1024, 4096, 16384, 49152} {
		if need <= size {
			out := binary.BigEndian.AppendUint32(make([]byte, 0, size), uint32(len(signed)))
			return append(append(out, signed...), make([]byte, size-need)...)
		}
	}
	panic("too long to pad")
}

func safetyCode(a, b []byte) string {
	if bytes.Compare(a, b) > 0 {
		a, b = b, a
	}
	long := kdf(sum(ctx(ctxSafetyCode), a, b), nil, infoSafety, 60)
	var out strings.Builder
	for i := 0; i < 60; i += 5 {
		n := new(big.Int).SetBytes(long[i : i+5])
		fmt.Fprintf(&out, "%05d", n.Mod(n, big.NewInt(100000)))
	}
	return out.String()
}

func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

type blendSong struct {
	ID     string `json:"youtube_id"`
	Artist string `json:"artist"`
	Weight uint32 `json:"weight"`
}

type blendPick struct {
	ID   string `json:"youtube_id"`
	From string `json:"from"` // both, low or high: the lower or higher account id
}

// blendOf follows spec/v1/friends.md, "Blend": low is the sample of the
// lower account id.
func blendOf(blendID []byte, week uint32, low, high []blendSong) ([]blendPick, uint64) {
	heaviest := func(songs []blendSong) map[string]blendSong {
		m := map[string]blendSong{}
		for _, s := range songs {
			if had, ok := m[s.ID]; !ok || s.Weight > had.Weight {
				m[s.ID] = s
			}
		}
		return m
	}
	l, h := heaviest(low), heaviest(high)
	var both, lows, highs []blendSong
	var shared, all uint64
	for _, s := range l {
		if o, ok := h[s.ID]; ok {
			all += uint64(max(s.Weight, o.Weight))
			s.Weight = min(s.Weight, o.Weight)
			shared += uint64(s.Weight)
			both = append(both, s)
		} else {
			all += uint64(s.Weight)
			lows = append(lows, s)
		}
	}
	for _, s := range h {
		if _, ok := l[s.ID]; !ok {
			all += uint64(s.Weight)
			highs = append(highs, s)
		}
	}
	tie := func(s blendSong) []byte {
		return sum(blendID, binary.BigEndian.AppendUint32(nil, week), []byte(s.ID))
	}
	for _, list := range [][]blendSong{both, lows, highs} {
		slices.SortFunc(list, func(a, b blendSong) int {
			if a.Weight != b.Weight {
				return int(b.Weight) - int(a.Weight)
			}
			return bytes.Compare(tie(a), tie(b))
		})
	}
	picks, artists := []blendPick{}, map[string]int{}
	take := func(s blendSong, from string) {
		artist := strings.ToLower(s.Artist)
		if len(picks) == blendSongs || (artist != "" && artists[artist] == blendPerArtist) {
			return
		}
		artists[artist]++
		picks = append(picks, blendPick{s.ID, from})
	}
	for _, s := range both {
		take(s, "both")
	}
	for i := range max(len(lows), len(highs)) {
		if i < len(lows) {
			take(lows[i], "low")
		}
		if i < len(highs) {
			take(highs[i], "high")
		}
	}
	match := new(big.Int)
	if all > 0 {
		match.Sqrt(new(big.Int).SetUint64(10000 * shared / all))
	}
	return picks, match.Uint64()
}

// FriendVectors is spec/vectors/v1/friends.json; spec/vectors/README.md
// documents each field.
type FriendVectors struct {
	Comment  string            `json:"comment"`
	Contexts map[string]string `json:"contexts"`

	From   friendAccount `json:"from"`
	To     friendAccount `json:"to"`
	Card   vectorCard    `json:"card"`
	Safety string        `json:"safety_code"`
	Invite vectorInvite  `json:"invite"`

	Hello  vectorHello  `json:"hello"`
	Letter vectorLetter `json:"letter"`
	Blends []vectorMix  `json:"blends"`

	Rejects []friendReject `json:"rejects"`
}

type friendAccount struct {
	AccountID   string       `json:"account_id"`
	GenesisAIK  string       `json:"genesis_aik"`
	AIKSeed     string       `json:"aik_seed"`
	AXKPrivate  string       `json:"axk_private"`
	AXKPublic   string       `json:"axk_public"`
	Fingerprint string       `json:"fingerprint"`
	Device      vectorDevice `json:"device"`
}

type vectorCard struct {
	Card      string   `json:"card"`
	Signature string   `json:"signature"`
	Signed    string   `json:"signed_card"`
	Handovers []string `json:"handovers"`
}

type vectorInvite struct {
	Secret     string `json:"secret"`
	Token      string `json:"token"`
	SecretHash string `json:"secret_hash"`
	Tag        string `json:"invite_tag"`
}

type vectorHello struct {
	Hello     string `json:"hello"`
	Signature string `json:"signature"`
	Signed    string `json:"signed_hello"`
	AAD       string `json:"hpke_aad"`
	Sealed    string `json:"sealed"`
}

type vectorLetter struct {
	LetterID  string `json:"letter_id"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
	Signed    string `json:"signed_letter"`
	AAD       string `json:"hpke_aad"`
	Sealed    string `json:"sealed"`
}

type vectorMix struct {
	Name    string      `json:"name"`
	BlendID string      `json:"blend_id"`
	Week    uint32      `json:"week"`
	Low     []blendSong `json:"low"`
	High    []blendSong `json:"high"`
	Songs   []blendPick `json:"songs"`
	Match   uint64      `json:"match_percent"`
}

type friendReject struct {
	Name   string `json:"name"`
	What   string `json:"what"` // hello or letter
	Reason string `json:"reason"`
	Sealed string `json:"sealed"`
}

// BuildFriends builds the friends vectors: the account of keys.json, after
// its hand-over, says hello and writes to a second account. seal is called
// once per sealed value, in the order they appear in the file.
func BuildFriends(seal sealer) FriendVectors {
	h := hex.EncodeToString
	accountID, aik, _, sender, _, _ := pairingChain()
	newAIK := edKey("aik/4")
	chain := BuildKeys(freshSeal).Chain
	hash := func(i int) []byte {
		b, err := hex.DecodeString(chain[i].LinkHash)
		if err != nil {
			panic(err)
		}
		return b
	}
	axk := xKey("axk")
	friendID, friendAIK, friendAXK := id("friend"), edKey("friend/aik"), xKey("friend/axk")
	receiver := newDevice("friend/device")

	stmt := handover(accountID, 4, hash(3), pub(aik), pub(newAIK))
	moved := msg(nil).uint(1, 4).bytes(2, hash(3)).bytes(3, pub(aik)).bytes(4, pub(newAIK)).
		bytes(5, sign(aik, ctxAIKHand, stmt)).bytes(6, sign(newAIK, ctxAIKPossess, stmt))
	card := msg(nil).bytes(1, accountID).bytes(2, pub(aik)).bytes(3, axk.PublicKey().Bytes()).
		bytes(4, pub(newAIK)).uint(5, 4)
	cardSig := sign(newAIK, ctxAccountCard, card)
	signedCard := msg(nil).bytes(1, card).bytes(2, cardSig)

	secret := seed("invite secret")
	token := kdf(secret, nil, infoInviteTok, 32)
	tag := mac(kdf(secret, nil, ctxInviteProof, 32), ctxInviteProof, accountID, pub(aik), friendID)

	song := item(1, "dQw4w9WgXcQ", "Never Gonna Give You Up", "Rick Astley", "https://example.org/a.jpg", 213000)
	profile := msg(nil).bytes(1, []byte("Ada")).bytes(2, []byte("Bass player")).bytes(3, song).uint(5, uint64(baseTimeMs))
	type helloParts struct {
		card, to, profile []byte
		signer            ed25519.PrivateKey
	}
	hello := func(p helloParts) (body, sg, signed []byte) {
		body = msg(nil).bytes(1, p.card).bytes(2, moved).bytes(3, p.to).bytes(4, p.profile).
			bytes(5, []byte("from the gig")).uint(6, uint64(baseTimeMs)).bytes(7, tag)
		sg = sign(p.signer, ctxFriendHello, body)
		return body, sg, msg(nil).bytes(1, body).bytes(2, sg)
	}
	good := helloParts{signedCard, friendID, profile, newAIK}
	helloAAD := join(accountID, friendID)
	sealHello := func(padded []byte) string {
		return h(seal(friendAXK.PublicKey(), ctxFriendHello, helloAAD, padded))
	}
	body, helloSig, signedHello := hello(good)

	letterID := id("letter")
	letter := func(from []byte, signer ed25519.PrivateKey) (payload, sg, signed []byte) {
		sent := msg(nil).bytes(1, song).bytes(2, []byte("listen to this"))
		payload = msg(nil).bytes(1, letterID).bytes(2, accountID).bytes(3, from).bytes(4, friendID).
			uint(5, 4).bytes(6, hash(4)).uint(7, uint64(baseTimeMs)).bytes(11, sent)
		sg = sign(signer, ctxLetter, payload)
		return payload, sg, msg(nil).bytes(1, payload).bytes(2, sg)
	}
	letterAAD := join(letterID, accountID, sender.id, friendID, receiver.id)
	sealLetter := func(aad, padded []byte) string {
		return h(seal(receiver.dxk.PublicKey(), ctxLetter, aad, padded))
	}
	payload, letterSig, signedLetter := letter(sender.id, sender.dsk)

	v := FriendVectors{
		Comment: "spec/v1/friends.md. Generated by spec/gen; the keys are throwaway.",
		Contexts: map[string]string{
			"account_card": ctxAccountCard, "friend_hello": ctxFriendHello, "letter": ctxLetter,
			"friend_fingerprint": ctxFriendPrint, "safety_code": ctxSafetyCode, "safety_digits": infoSafety,
			"invite_token": infoInviteTok, "invite_proof": ctxInviteProof,
		},
		From: friendAccount{
			AccountID: h(accountID), GenesisAIK: h(pub(aik)), AIKSeed: h(newAIK.Seed()),
			AXKPrivate: h(axk.Bytes()), AXKPublic: h(axk.PublicKey().Bytes()),
			Fingerprint: h(sum(ctx(ctxFriendPrint), accountID, pub(aik))[:20]), Device: describe(sender),
		},
		To: friendAccount{
			AccountID: h(friendID), GenesisAIK: h(pub(friendAIK)), AIKSeed: h(friendAIK.Seed()),
			AXKPrivate: h(friendAXK.Bytes()), AXKPublic: h(friendAXK.PublicKey().Bytes()),
			Fingerprint: h(sum(ctx(ctxFriendPrint), friendID, pub(friendAIK))[:20]), Device: describe(receiver),
		},
		Card:   vectorCard{Card: h(card), Signature: h(cardSig), Signed: h(signedCard), Handovers: []string{h(moved)}},
		Safety: safetyCode(join(accountID, pub(aik)), join(friendID, pub(friendAIK))),
		Invite: vectorInvite{Secret: h(secret), Token: h(token), SecretHash: h(sum(token)), Tag: h(tag)},
		Hello: vectorHello{Hello: h(body), Signature: h(helloSig), Signed: h(signedHello), AAD: h(helloAAD),
			Sealed: sealHello(padFriend(signedHello))},
		Letter: vectorLetter{LetterID: h(letterID), Payload: h(payload), Signature: h(letterSig),
			Signed: h(signedLetter), AAD: h(letterAAD), Sealed: sealLetter(letterAAD, padFriend(signedLetter))},
		Blends: buildBlends(),
	}

	reject := func(name, what, reason, sealed string) {
		v.Rejects = append(v.Rejects, friendReject{name, what, reason, sealed})
	}
	badHello := func(f func(*helloParts)) string {
		p := good
		f(&p)
		_, _, signed := hello(p)
		return sealHello(padFriend(signed))
	}
	reject("card_signed_by_the_outgoing_aik", "hello", "the card's signature is by the AIK handed over from, which a removed device holds",
		badHello(func(p *helloParts) { p.card = msg(nil).bytes(1, card).bytes(2, sign(aik, ctxAccountCard, card)) }))
	reject("signed_by_the_outgoing_aik", "hello", "the hello's signature is by the AIK handed over from",
		badHello(func(p *helloParts) { p.signer = aik }))
	reject("for_another_account", "hello", "to_account_id is not the receiver's, though sealed to it",
		badHello(func(p *helloParts) { p.to = id("another") }))
	reject("picture_not_a_jpeg", "hello", "Profile.picture does not start as a JPEG does",
		badHello(func(p *helloParts) {
			p.profile = msg(nil).bytes(1, []byte("Ada")).bytes(4, []byte("GIF89a")).uint(5, uint64(baseTimeMs))
		}))
	dirty := padFriend(signedHello)
	dirty[len(dirty)-1] = 1
	reject("padding_not_zero", "hello", "the last padding byte is 1", sealHello(dirty))

	_, _, asOther := letter(id("another device"), sender.dsk)
	reject("another_sender_inside", "letter", "from_device_id inside is not the envelope's",
		sealLetter(letterAAD, padFriend(asOther)))
	_, _, forged := letter(sender.id, receiver.dsk)
	reject("signed_by_another_device", "letter", "the signature is not by the sending device's DSK",
		sealLetter(letterAAD, padFriend(forged)))
	reject("sealed_for_another_device", "letter", "the associated data names another device of the receiver",
		sealLetter(join(letterID, accountID, sender.id, friendID, id("another device")), padFriend(signedLetter)))
	return v
}

func buildBlends() []vectorMix {
	mix := func(name string, week uint32, low, high []blendSong) vectorMix {
		blendID := id("blend/" + name)
		songs, match := blendOf(blendID, week, low, high)
		return vectorMix{name, hex.EncodeToString(blendID), week, low, high, songs, match}
	}
	many := func(prefix string, n int) []blendSong {
		out := make([]blendSong, n)
		for i := range out {
			// Pairs of equal weight, so the tie break decides.
			out[i] = blendSong{fmt.Sprintf("%s-%02d", prefix, i), fmt.Sprintf("%s artist %d", prefix, i/2), uint32(1000 - i/2*10)}
		}
		return out
	}
	return []vectorMix{
		mix("shared_first", 2900,
			[]blendSong{{"one", "A", 1000}, {"two", "B", 700}, {"mine", "C", 900}},
			[]blendSong{{"two", "B", 1000}, {"one", "A", 200}, {"theirs", "D", 950}}),
		mix("three_by_one_artist", 2901,
			[]blendSong{{"a1", "Same", 1000}, {"a2", "SAME", 900}, {"a3", "same", 800}, {"a4", "Same", 700}, {"b1", "Other", 1}},
			[]blendSong{{"n1", "", 1000}, {"n2", "", 900}, {"n3", "", 800}, {"n4", "", 700}}),
		mix("a_song_twice", 2902,
			[]blendSong{{"x", "A", 100}, {"x", "A", 1000}}, []blendSong{{"x", "A", 500}}),
		mix("fifty_with_ties", 2903, append(many("both", 10), many("low", 60)...), append(many("both", 10), many("high", 60)...)),
		mix("nothing_shared", 2904, many("low", 2), nil),
		mix("empty", 2905, nil, nil),
	}
}
