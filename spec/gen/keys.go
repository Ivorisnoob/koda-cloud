package gen

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/hex"
)

// Labels of spec/v1/keys.md.
const (
	ctxKeyUpdate  = "koda-cloud/v1/key-update" // signature context
	infoKeyUpdate = "koda-cloud/v1/key-update" // HPKE info
	ctxAIKHand    = "koda-cloud/v1/aik-handover"
	ctxAIKPossess = "koda-cloud/v1/aik-possession"
)

// pairingChain is the account of pairing.json as BuildPairing makes it:
// E's genesis, then the link adding N at seq 1.
func pairingChain() (accountID []byte, aik ed25519.PrivateKey, e, n device, genesis, add link) {
	accountID = id("account")
	aik = edKey("aik")
	e = newDevice("existing")
	ek, es := e.entry(accountID, pub(aik))
	genesisBody := msg(nil).bytes(1, pub(aik)).bytes(2, msg(nil).bytes(1, ek).bytes(2, es))
	genesis = newLink(aik, msg(nil).uint(1, 1).bytes(2, accountID).uint(5, uint64(baseTimeMs)).bytes(10, genesisBody))
	n = newDevice("new")
	nk, ns := n.entry(accountID, pub(aik))
	entry := msg(nil).bytes(1, nk).bytes(2, ns)
	add = newLink(aik, msg(nil).uint(1, 1).bytes(2, accountID).uint(3, 1).bytes(4, genesis.hash).
		uint(5, uint64(baseTimeMs+60_000)).bytes(11, msg(nil).bytes(1, entry)))
	return
}

func handover(accountID []byte, seq uint64, prev, oldAIK, newAIK []byte) []byte {
	out := append([]byte{}, accountID...)
	out = append(out, u64(seq)...)
	out = append(out, prev...)
	out = append(out, oldAIK...)
	return append(out, newAIK...)
}

func keyUpdateAAD(accountID []byte, seq uint64, deviceID []byte) []byte {
	out := append([]byte{}, accountID...)
	out = append(out, u64(seq)...)
	return append(out, deviceID...)
}

// KeyVectors is spec/vectors/v1/keys.json; spec/vectors/README.md
// documents each field.
type KeyVectors struct {
	Comment  string            `json:"comment"`
	Contexts map[string]string `json:"contexts"`

	AccountID string                  `json:"account_id"`
	Devices   map[string]vectorDevice `json:"devices"`
	AIKs      []vectorAIK             `json:"aiks"`
	ARKs      []string                `json:"arks"`
	Chain     []vectorLink            `json:"chain"`
	Updates   []vectorKeyUpdate       `json:"updates"`
	Rejects   []keyReject             `json:"rejects"`
}

type vectorAIK struct {
	FromSeq uint64 `json:"from_seq"`
	Seed    string `json:"seed"`
	Public  string `json:"public"`
}

type vectorKeyUpdate struct {
	Seq       uint64 `json:"seq"`
	Recipient string `json:"recipient"`
	Epoch     uint64 `json:"epoch"`
	Contents  string `json:"contents"`
	Signature string `json:"signature"`
	Signed    string `json:"signed_key_update"`
	AAD       string `json:"hpke_aad"`
	Sealed    string `json:"sealed"`
}

// keyReject is a sealed update a recipient must refuse at a step of
// keys.md, "Receiving", delivered with seq.
type keyReject struct {
	Name      string `json:"name"`
	Recipient string `json:"recipient"`
	Seq       uint64 `json:"seq"`
	Step      int    `json:"step"`
	Reason    string `json:"reason"`
	Sealed    string `json:"sealed"`
}

// keyContents is a KeyUpdateContents, in field order.
func keyContents(accountID []byte, seq uint64, linkHash, deviceID []byte, epoch uint64, ark, aikSeed []byte) []byte {
	return msg(nil).bytes(1, accountID).uint(2, seq).bytes(3, linkHash).bytes(4, deviceID).
		uint(5, epoch).bytes(6, ark).bytes(7, aikSeed)
}

// BuildKeys builds every key update vector. seal is called once per sealed
// value, in the order they appear in the file: the updates, then the
// rejects.
func BuildKeys(seal sealer) KeyVectors {
	h := hex.EncodeToString
	accountID, aik, e, n, genesis, add := pairingChain()
	third := newDevice("third")
	devices := map[string]device{"existing": e, "new": n, "third": third}
	arks := [][]byte{seed("ark/0"), seed("ark/1"), seed("ark/2")}

	// seq 2: E rotates to epoch 1.
	rotate := newLink(aik, msg(nil).uint(1, 1).bytes(2, accountID).uint(3, 2).bytes(4, add.hash).
		uint(5, uint64(baseTimeMs+120_000)).bytes(13, msg(nil).uint(1, 1)))
	// seq 3: E adds a third device.
	tk, ts := third.entry(accountID, pub(aik))
	addThird := newLink(aik, msg(nil).uint(1, 1).bytes(2, accountID).uint(3, 3).bytes(4, rotate.hash).
		uint(5, uint64(baseTimeMs+180_000)).bytes(11, msg(nil).bytes(1, msg(nil).bytes(1, tk).bytes(2, ts))))
	// seq 4: N removes E and hands the account over to a new AIK, epoch 2.
	newAIK := edKey("aik/4")
	stmt := handover(accountID, 4, addThird.hash, pub(aik), pub(newAIK))
	removeBody := msg(nil).bytes(1, e.id).uint(2, 2).bytes(3, pub(newAIK)).
		bytes(4, sign(aik, ctxAIKHand, stmt)).bytes(5, sign(newAIK, ctxAIKPossess, stmt))
	remove := newLink(aik, msg(nil).uint(1, 1).bytes(2, accountID).uint(3, 4).bytes(4, addThird.hash).
		uint(5, uint64(baseTimeMs+240_000)).bytes(12, removeBody))

	type spec struct {
		seq       uint64
		recipient string
		linkHash  []byte
		epoch     uint64
		aikSeed   []byte
		signer    ed25519.PrivateKey
	}
	var updates []vectorKeyUpdate
	make1 := func(s spec) vectorKeyUpdate {
		d := devices[s.recipient]
		c := keyContents(accountID, s.seq, s.linkHash, d.id, s.epoch, arks[s.epoch], s.aikSeed)
		sg := sign(s.signer, ctxKeyUpdate, c)
		signed := msg(nil).bytes(1, c).bytes(2, sg)
		aad := keyUpdateAAD(accountID, s.seq, d.id)
		return vectorKeyUpdate{
			Seq: s.seq, Recipient: s.recipient, Epoch: s.epoch,
			Contents: h(c), Signature: h(sg), Signed: h(signed), AAD: h(aad),
			Sealed: h(seal(d.dxk.PublicKey(), infoKeyUpdate, aad, signed)),
		}
	}
	for _, s := range []spec{
		{2, "existing", rotate.hash, 1, nil, aik},
		{2, "new", rotate.hash, 1, nil, aik},
		{4, "new", remove.hash, 2, newAIK.Seed(), newAIK},
		{4, "third", remove.hash, 2, newAIK.Seed(), newAIK},
	} {
		updates = append(updates, make1(s))
	}

	// Rejects, each delivered to N. A sealed value is built from its parts,
	// so every reject differs from a valid update in one thing only.
	type part struct {
		to       *ecdh.PublicKey
		aadSeq   uint64
		aadDev   []byte
		contents []byte
		signer   ed25519.PrivateKey
	}
	good := func(seq uint64) part {
		lh, ep, as := remove.hash, uint64(2), newAIK.Seed()
		signer := newAIK
		if seq == 2 {
			lh, ep, as, signer = rotate.hash, 1, nil, aik
		}
		return part{to: n.dxk.PublicKey(), aadSeq: seq, aadDev: n.id,
			contents: keyContents(accountID, seq, lh, n.id, ep, arks[ep], as), signer: signer}
	}
	sealPart := func(p part) string {
		signed := msg(nil).bytes(1, p.contents).bytes(2, sign(p.signer, ctxKeyUpdate, p.contents))
		return h(seal(p.to, infoKeyUpdate, keyUpdateAAD(accountID, p.aadSeq, p.aadDev), signed))
	}
	with := func(seq uint64, f func(*part)) string {
		p := good(seq)
		f(&p)
		return sealPart(p)
	}
	rejects := []keyReject{
		{"sealed_to_another_device", "new", 4, 1, "sealed to the third device's DXK with its associated data",
			with(4, func(p *part) { p.to, p.aadDev = third.dxk.PublicKey(), third.id })},
		{"associated_data_of_another_seq", "new", 4, 1, "sealed with seq 2 in the associated data, delivered as seq 4",
			with(4, func(p *part) { p.aadSeq = 2 })},
		{"unknown_field", "new", 4, 2, "KeyUpdateContents carries field 8, which the schema does not declare",
			with(4, func(p *part) { p.contents = msg(p.contents).uint(8, 1) })},
		{"another_link", "new", 4, 3, "link_hash is the hash of the link at seq 3",
			with(4, func(p *part) {
				p.contents = keyContents(accountID, 4, addThird.hash, n.id, 2, arks[2], newAIK.Seed())
			})},
		{"another_recipient", "new", 4, 3, "device_id is the third device's, though sealed to N",
			with(4, func(p *part) {
				p.contents = keyContents(accountID, 4, remove.hash, third.id, 2, arks[2], newAIK.Seed())
			})},
		{"signed_by_the_outgoing_aik", "new", 4, 4, "a removal's update signed by the AIK it hands over from, which the removed device holds",
			with(4, func(p *part) { p.signer = aik })},
		{"wrong_epoch", "new", 4, 5, "epoch 3, not the removal's new epoch 2",
			with(4, func(p *part) {
				p.contents = keyContents(accountID, 4, remove.hash, n.id, 3, arks[2], newAIK.Seed())
			})},
		{"aik_seed_not_the_new_aik", "new", 4, 5, "aik_seed whose public key is not new_aik_public",
			with(4, func(p *part) {
				p.contents = keyContents(accountID, 4, remove.hash, n.id, 2, arks[2], seed("another aik"))
			})},
		{"rotation_with_an_aik", "new", 2, 5, "a rotation's update carrying an aik_seed",
			with(2, func(p *part) {
				p.contents = keyContents(accountID, 2, rotate.hash, n.id, 1, arks[1], aik.Seed())
			})},
		{"removal_without_an_aik", "new", 4, 5, "a removal's update without the new AIK",
			with(4, func(p *part) {
				p.contents = keyContents(accountID, 4, remove.hash, n.id, 2, arks[2], nil)
			})},
	}

	vd := map[string]vectorDevice{}
	for k, d := range devices {
		vd[k] = describe(d)
	}
	var arkHex []string
	for _, a := range arks {
		arkHex = append(arkHex, h(a))
	}
	return KeyVectors{
		Comment: "Key update vectors (spec/v1/keys.md). Generated by spec/gen; do not edit.",
		Contexts: map[string]string{
			"key_update": ctxKeyUpdate, "key_update_info": infoKeyUpdate,
			"chain_link": ctxChainLink, "chain_link_hash": ctxChainLinkHash, "device_binding": ctxBinding,
			"aik_handover": ctxAIKHand, "aik_possession": ctxAIKPossess,
		},
		AccountID: h(accountID),
		Devices:   vd,
		AIKs: []vectorAIK{
			{0, h(aik.Seed()), h(pub(aik))},
			{5, h(newAIK.Seed()), h(pub(newAIK))},
		},
		ARKs: arkHex,
		Chain: []vectorLink{
			{0, h(genesis.payload), h(genesis.signature), h(genesis.hash)},
			{1, h(add.payload), h(add.signature), h(add.hash)},
			{2, h(rotate.payload), h(rotate.signature), h(rotate.hash)},
			{3, h(addThird.payload), h(addThird.signature), h(addThird.hash)},
			{4, h(remove.payload), h(remove.signature), h(remove.hash)},
		},
		Updates: updates,
		Rejects: rejects,
	}
}
