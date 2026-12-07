package gen

import (
	"crypto/ed25519"
	"encoding/hex"
)

// Labels of spec/v1/live.md.
const (
	infoPresenceKey = "koda-cloud/v1/presence-key"  // HKDF info
	ctxSelf         = "koda-cloud/v1/self"          // signature context
	ctxSelfEnvelope = "koda-cloud/v1/self-envelope" // associated data context
)

// selfSizes are the ciphertext sizes a self message may have.
var selfSizes = []int{256, 1024, 4096, 16384, 49152}

const selfOverhead = 1 + 8 + 24 + 16

func presenceKey(ark, accountID []byte, epoch uint64) []byte {
	return kdf(ark, append(append([]byte{}, accountID...), u64(epoch)...), infoPresenceKey, 32)
}

func selfAAD(accountID, from []byte, epoch uint64) []byte {
	a := append(ctx(ctxSelfEnvelope), accountID...)
	a = append(a, from...)
	return append(a, u64(epoch)...)
}

// sealSelfPadded seals a padded plaintext as live.md's envelope.
func sealSelfPadded(pk, nonce, aad []byte, epoch uint64, padded []byte) []byte {
	head := append([]byte{suiteV1}, u64(epoch)...)
	return sealX(pk, nonce, aad, padded, append(head, nonce...))
}

// padSelf puts a SignedSelf in the smallest size that holds it.
func padSelf(signed []byte) []byte {
	need := selfOverhead + 4 + len(signed)
	for _, s := range selfSizes {
		if s >= need {
			padded := make([]byte, s-selfOverhead)
			copy(padded, lenPrefixed(signed))
			return padded
		}
	}
	panic("self message too large")
}

func signedSelf(dsk ed25519.PrivateKey, payload []byte) (sig, signed []byte) {
	sig = sign(dsk, ctxSelf, payload)
	return sig, msg(nil).bytes(1, payload).bytes(2, sig)
}

func boolean(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

// item is self.proto's Item.
func item(kind uint64, youtubeID, title, artist, artwork string, durationMs uint64) []byte {
	return msg(nil).uint(1, kind).bytes(2, []byte(youtubeID)).bytes(3, []byte(title)).
		bytes(4, []byte(artist)).bytes(5, []byte(artwork)).uint(6, durationMs)
}

type LiveVectors struct {
	Comment     string            `json:"comment"`
	Contexts    map[string]string `json:"contexts"`
	AccountID   string            `json:"account_id"`
	Epoch       uint64            `json:"epoch"`
	ARK         string            `json:"ark"`
	PresenceKey string            `json:"presence_key"`
	Head        uint64            `json:"head"`
	Counter     vectorCounter     `json:"next_counter"`
	Messages    []vectorSelf      `json:"messages"`
	Rejects     []selfReject      `json:"rejects"`
}

// vectorCounter is one next_counter case: from last and the clock.
type vectorCounter struct {
	Cases [][3]uint64 `json:"cases"`
}

type vectorSelf struct {
	Name       string `json:"name"`
	Sender     string `json:"sender"`
	From       string `json:"from"`
	Me         string `json:"me"`
	NowMs      int64  `json:"now_ms"`
	Payload    string `json:"payload"`
	Signature  string `json:"signature"`
	SignedSelf string `json:"signed_self"`
	Nonce      string `json:"nonce"`
	AAD        string `json:"aad"`
	Ciphertext string `json:"ciphertext"`
}

// selfReject is a sealed message, with what the server delivered it with
// and where the receiver stands, which a receiver refuses at step.
type selfReject struct {
	Name        string `json:"name"`
	Step        int    `json:"step"`
	Reason      string `json:"reason"`
	From        string `json:"from"`
	Me          string `json:"me"`
	LastCounter uint64 `json:"last_counter"`
	NowMs       int64  `json:"now_ms"`
	Ciphertext  string `json:"ciphertext"`
}

// BuildLive builds the self message vectors on the account and chain of
// the pairing vectors: the existing device and the new one, chain head 1,
// epoch 0.
func BuildLive() LiveVectors {
	h := hex.EncodeToString
	accountID, _, e, n, genesis, add := pairingChain()
	ark := seed("ark/0")
	const epoch = 0
	pk := presenceKey(ark, accountID, epoch)
	sent := uint64(baseTimeMs + 300_000)

	occ := func(i int) []byte { return id("occurrence/" + string(rune('a'+i))) }
	song := item(1, "dQw4w9WgXcQ", "Placeholder Song", "Placeholder Artist", "https://example.org/art/1.jpg", 213_000)

	payload := func(sender device, chainSeq uint64, chainHash []byte, counter, sentMs uint64, field int, body []byte) []byte {
		return msg(nil).bytes(1, accountID).bytes(2, sender.id).uint(3, epoch).uint(4, chainSeq).
			bytes(5, chainHash).uint(6, counter).uint(7, sentMs).bytes(field, body)
	}

	presence := msg(nil).uint(1, 2).bytes(2, song).uint(3, 61_500).uint(4, sent-200).uint(5, 1).
		uint(6, 1000).uint(7, 12).uint(8, 80)
	handoffNonce := id("handoff/nonce")
	request := msg(nil).bytes(1, handoffNonce).bytes(2, e.id)
	state := msg(nil).bytes(1, handoffNonce).bytes(2, n.id)
	for i, yt := range []string{"dQw4w9WgXcQ", "9bZkp7q19f0", "dQw4w9WgXcQ"} {
		state = state.bytes(3, msg(nil).bytes(1, occ(i)).uint(2, 1).bytes(3, []byte(yt)).uint(4, boolean(i == 2)))
	}
	state = state.bytes(4, occ(0)).bytes(5, song).uint(6, 62_000).uint(7, sent+900).uint(8, 1).uint(9, 1000).
		uint(10, 1)
	for _, i := range []int{2, 0, 1} {
		state = state.bytes(11, occ(i))
	}
	state = state.uint(12, 2).bytes(13, []byte("radio:placeholder"))
	done := msg(nil).bytes(1, handoffNonce).bytes(2, e.id)
	play := msg(nil).bytes(1, handoffNonce).bytes(2, n.id).uint(3, sent-61_500).uint(4, 60_800).uint(5, 1)
	seek := msg(nil).bytes(1, e.id).uint(2, 5).uint(3, 90_000)
	queueAdd := msg(nil).bytes(1, e.id).uint(2, 8).bytes(5, item(2, "jNQXAC9IVRw", "Placeholder Video", "Placeholder Channel", "", 19_000)).uint(8, 1)

	type spec struct {
		name     string
		sender   device
		to       device
		chainSeq uint64
		counter  uint64
		sentMs   uint64
		field    int
		body     []byte
	}
	specs := []spec{
		{"presence", e, n, 1, sent * 1000, sent, 10, presence},
		{"handoff_request", n, e, 1, sent*1000 + 500, sent + 500, 11, request},
		{"handoff_state", e, n, 1, sent*1000 + 1000, sent + 1000, 12, state},
		{"handoff_done", n, e, 1, sent*1000 + 2000, sent + 2000, 13, done},
		{"command_seek", n, e, 1, sent*1000 + 3000, sent + 3000, 14, seek},
		{"command_queue_add", n, e, 0, sent*1000 + 4000, sent + 4000, 14, queueAdd},
		// Sent just before handoff_state; last here so the messages above keep their bytes.
		{"handoff_play", e, n, 1, sent*1000 + 900, sent + 900, 15, play},
	}
	hashes := map[uint64][]byte{0: genesis.hash, 1: add.hash}
	names := map[string]string{h(e.id): "existing", h(n.id): "new"}

	var msgs []vectorSelf
	for i, s := range specs {
		p := payload(s.sender, s.chainSeq, hashes[s.chainSeq], s.counter, s.sentMs, s.field, s.body)
		sig, signed := signedSelf(s.sender.dsk, p)
		nonce := seed("self nonce/" + s.name)[:24]
		aad := selfAAD(accountID, s.sender.id, epoch)
		msgs = append(msgs, vectorSelf{
			Name: s.name, Sender: names[h(s.sender.id)], From: h(s.sender.id), Me: h(s.to.id),
			NowMs:   int64(s.sentMs) + int64(1500+i*10),
			Payload: h(p), Signature: h(sig), SignedSelf: h(signed),
			Nonce: h(nonce), AAD: h(aad),
			Ciphertext: h(sealSelfPadded(pk, nonce, aad, epoch, padSelf(signed))),
		})
	}

	// Rejects, each on the seek command from the new device to the
	// existing one unless it says otherwise.
	base := specs[4]
	now := int64(base.sentMs) + 1500
	sealWith := func(sender device, signer ed25519.PrivateKey, aadFrom []byte, ep uint64, key []byte, p []byte, label string) []byte {
		_, signed := signedSelf(signer, p)
		nonce := seed("self reject nonce/" + label)[:24]
		return sealSelfPadded(key, nonce, selfAAD(accountID, aadFrom, ep), ep, padSelf(signed))
	}
	good := payload(n, 1, add.hash, base.counter, base.sentMs, 14, seek)
	goodCT := sealWith(n, n.dsk, n.id, epoch, pk, good, "good")
	reject := func(name string, step int, reason string, from []byte, last uint64, nowMs int64, ct []byte) selfReject {
		return selfReject{Name: name, Step: step, Reason: reason, From: h(from), Me: h(e.id), LastCounter: last, NowMs: nowMs, Ciphertext: h(ct)}
	}

	flipped := append([]byte{}, goodCT...)
	flipped[len(flipped)-1] ^= 1
	epochOne := sealWith(n, n.dsk, n.id, 1, presenceKey(ark, accountID, 1), good, "epoch 1")
	odd := append(append([]byte{}, goodCT...), make([]byte, 44)...) // 300 bytes
	_, signedGood := signedSelf(n.dsk, good)
	dirty := padSelf(signedGood)
	dirty[len(dirty)-1] = 1
	dirtyCT := sealSelfPadded(pk, seed("self reject nonce/padding")[:24], selfAAD(accountID, n.id, epoch), epoch, dirty)
	twoBodies := msg(append([]byte{}, payload(n, 1, add.hash, base.counter, base.sentMs, 13, done)...)).bytes(14, seek)
	// As payload() but with two bodies, fields 13 and 14 in order.
	otherAccount := msg(nil).bytes(1, id("other account")).bytes(2, n.id).uint(4, 1).bytes(5, add.hash).
		uint(6, base.counter).uint(7, base.sentMs).bytes(14, seek)
	ahead := payload(n, 5, add.hash, base.counter, base.sentMs, 14, seek)
	wrongHash := payload(n, 0, add.hash, base.counter, base.sentMs, 14, seek)
	forNew := payload(n, 1, add.hash, base.counter, base.sentMs, 14, msg(nil).bytes(1, n.id).uint(2, 5).uint(3, 90_000))
	noVolume := payload(n, 1, add.hash, base.counter, base.sentMs, 14, msg(nil).bytes(1, e.id).uint(2, 6).uint(4, 101))
	stranger := newDevice("stranger")

	rejects := []selfReject{
		reject("truncated", 1, "size or suite", n.id, 0, now, goodCT[:255]),
		reject("not a size", 1, "size or suite", n.id, 0, now, odd),
		reject("another epoch", 1, "not the current epoch", n.id, 0, now, epochOne),
		reject("tampered", 2, "does not open", n.id, 0, now, flipped),
		reject("misattributed by the server", 2, "does not open", e.id, 0, now, goodCT),
		reject("padding not zero", 3, "padding not zero", n.id, 0, now, dirtyCT),
		reject("two bodies", 3, "SelfPayload", n.id, 0, now, sealWith(n, n.dsk, n.id, epoch, pk, twoBodies, "two bodies")),
		reject("volume above 100", 3, "SelfPayload", n.id, 0, now, sealWith(n, n.dsk, n.id, epoch, pk, noVolume, "volume")),
		reject("another account", 4, "fields differ from the envelope's", n.id, 0, now, sealWith(n, n.dsk, n.id, epoch, pk, otherAccount, "account")),
		reject("chain ahead", 5, "chain behind", n.id, 0, now, sealWith(n, n.dsk, n.id, epoch, pk, ahead, "ahead")),
		reject("chain hash not the link's", 5, "chain head is not in the verified chain", n.id, 0, now, sealWith(n, n.dsk, n.id, epoch, pk, wrongHash, "hash")),
		reject("signed by another key", 5, "signature", n.id, 0, now, sealWith(n, stranger.dsk, n.id, epoch, pk, good, "stranger")),
		reject("replayed", 6, "counter not above the last", n.id, base.counter, now, goodCT),
		reject("too old", 6, "outside the 60 s window", n.id, 0, int64(base.sentMs)+60_001, goodCT),
		reject("from the future", 6, "outside the 60 s window", n.id, 0, int64(base.sentMs)-60_001, goodCT),
		reject("for another device", 7, "for another device", n.id, 0, now, sealWith(n, n.dsk, n.id, epoch, pk, forNew, "addressee")),
	}

	return LiveVectors{
		Comment: "Self messages of spec/v1/live.md on the account and chain of pairing.json (head 1, epoch 0). " +
			"Each message opens for the receiver `me` at `now_ms` with no counter seen from `from`. " +
			"next_counter cases are [last, unix_ms, next].",
		Contexts:    map[string]string{"presence_key": infoPresenceKey, "signature": ctxSelf, "envelope": ctxSelfEnvelope},
		AccountID:   h(accountID),
		Epoch:       epoch,
		ARK:         h(ark),
		PresenceKey: h(pk),
		Head:        1,
		Counter: vectorCounter{Cases: [][3]uint64{
			{0, uint64(baseTimeMs), uint64(baseTimeMs) * 1000},
			{uint64(baseTimeMs)*1000 + 7, uint64(baseTimeMs), uint64(baseTimeMs)*1000 + 8},
			{5, 0, 6},
		}},
		Messages: msgs,
		Rejects:  rejects,
	}
}
