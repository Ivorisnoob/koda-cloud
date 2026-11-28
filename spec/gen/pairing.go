package gen

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
)

// Labels of spec/v1/pairing.md, "The exchange". Hash and HMAC contexts are
// written as ctx(c): the ASCII string followed by one 0x00 byte. HKDF info
// and HPKE info are the ASCII strings alone, with no 0x00.
const (
	ctxPairCommit   = "koda-cloud/v1/pair-commit"     // hash context
	ctxTranscript   = "koda-cloud/v1/pair-transcript" // hash context
	ctxPairBinding  = "koda-cloud/v1/pair-binding"    // HMAC context
	ctxPairConfirm  = "koda-cloud/v1/pair-confirm"    // HMAC context
	ctxPairFinished = "koda-cloud/v1/pair-finished"   // HMAC context
	infoPairKey     = "koda-cloud/v1/pair-key"        // HKDF info
	infoDigits      = "koda-cloud/v1/pair-digits"     // HKDF info
	infoPairSecrets = "koda-cloud/v1/pair-secrets"    // HPKE info

	// From spec/v1/signatures.md and chain.md.
	ctxChainLink     = "koda-cloud/v1/chain-link"
	ctxChainLinkHash = "koda-cloud/v1/chain-link-hash"
	ctxBinding       = "koda-cloud/v1/device-binding"
	// From spec/v1/auth.md.
	ctxServerID = "koda-cloud/v1/server-id"
)

const origin = "https://cloud.example.org"

// baseTimeMs is the created_ms of the generated genesis link.
const baseTimeMs int64 = 1764000000000

var idText = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

func seed(label string) []byte {
	s := sha256.Sum256([]byte("koda-cloud test key/pairing/" + label))
	return s[:]
}

func edKey(label string) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(seed(label)) }

func xKey(label string) *ecdh.PrivateKey {
	k, err := ecdh.X25519().NewPrivateKey(seed(label))
	if err != nil {
		panic(err)
	}
	return k
}

func id(label string) []byte { return seed("id/" + label)[:16] }

func sum(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// ctx is a context string followed by its 0x00 separator.
func ctx(s string) []byte { return append([]byte(s), 0) }

func mac(key []byte, context string, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(ctx(context))
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

func kdf(secret, salt []byte, info string, n int) []byte {
	k, err := hkdf.Key(sha256.New, secret, salt, info, n)
	if err != nil {
		panic(err)
	}
	return k
}

func sign(k ed25519.PrivateKey, context string, m []byte) []byte {
	return ed25519.Sign(k, append(ctx(context), m...))
}

func pub(k ed25519.PrivateKey) []byte { return k.Public().(ed25519.PublicKey) }

// device is a device's keys.
type device struct {
	id  []byte
	dsk ed25519.PrivateKey
	dxk *ecdh.PrivateKey
}

func newDevice(label string) device {
	return device{id: id(label), dsk: edKey(label + "/dsk"), dxk: xKey(label + "/dxk")}
}

func (d device) keys() []byte {
	return msg(nil).bytes(1, d.id).bytes(2, pub(d.dsk)).bytes(3, d.dxk.PublicKey().Bytes())
}

// entry is the device's DeviceKeys and binding signature, bound to an
// account and its AIK.
func (d device) entry(accountID, aikPublic []byte) (keys, signature []byte) {
	keys = d.keys()
	signature = sign(d.dsk, ctxBinding, append(append(append([]byte{}, accountID...), aikPublic...), keys...))
	return keys, signature
}

// link is a signed chain link and its hash.
type link struct {
	payload, signature, hash []byte
}

func newLink(aik ed25519.PrivateKey, payload []byte) link {
	return link{payload: payload, signature: sign(aik, ctxChainLink, payload), hash: sum(ctx(ctxChainLinkHash), payload)}
}

// sealer seals the account secrets. Fresh sealing draws an HPKE ephemeral
// key from crypto/rand; to check the vectors without depending on that
// draw, the check passes the sealed bytes from the file instead, after
// opening them.
type sealer func(recipient *ecdh.PublicKey, info string, aad, plaintext []byte) []byte

// Suite is the v1 HPKE suite (security.md section 2).
var (
	suiteKDF  = hpke.HKDFSHA256()
	suiteAEAD = hpke.ChaCha20Poly1305()
)

func freshSeal(recipient *ecdh.PublicKey, info string, aad, plaintext []byte) []byte {
	pk, err := hpke.NewDHKEMPublicKey(recipient)
	if err != nil {
		panic(err)
	}
	enc, s, err := hpke.NewSender(pk, suiteKDF, suiteAEAD, []byte(info))
	if err != nil {
		panic(err)
	}
	ct, err := s.Seal(aad, plaintext)
	if err != nil {
		panic(err)
	}
	return append(enc, ct...)
}

func openSealed(recipient *ecdh.PrivateKey, info string, aad, sealed []byte) ([]byte, error) {
	if len(sealed) < 32 {
		return nil, fmt.Errorf("sealed too short")
	}
	k, err := hpke.NewDHKEMPrivateKey(recipient)
	if err != nil {
		return nil, err
	}
	r, err := hpke.NewRecipient(sealed[:32], k, suiteKDF, suiteAEAD, []byte(info))
	if err != nil {
		return nil, err
	}
	return r.Open(aad, sealed[32:])
}

// step is one mailbox message body and who posts it.
type step struct {
	From string `json:"from"`
	Step string `json:"step"`
	Body string `json:"body"`
}

// reject is a mailbox body a receiver must refuse at the step it stands in
// for, and why.
type reject struct {
	Name   string `json:"name"`
	Step   string `json:"step"`
	Reason string `json:"reason"`
	Body   string `json:"body"`
}

type vectorLink struct {
	Seq           uint64 `json:"seq"`
	SignedPayload string `json:"signed_payload"`
	Signature     string `json:"signature"`
	LinkHash      string `json:"link_hash"`
}

type vectorDevice struct {
	DeviceID   string `json:"device_id"`
	DSKSeed    string `json:"dsk_seed"`
	DSKPublic  string `json:"dsk_public"`
	DXKPrivate string `json:"dxk_private"`
	DXKPublic  string `json:"dxk_public"`
}

// PairingVectors is spec/vectors/v1/pairing.json; spec/vectors/README.md
// documents each field.
type PairingVectors struct {
	Comment  string            `json:"comment"`
	Contexts map[string]string `json:"contexts"`
	Origin   string            `json:"origin"`
	ServerID string            `json:"server_id"`

	MailboxID   string `json:"mailbox_id"`
	MailboxText string `json:"mailbox_id_text"`
	QR          string `json:"qr"`

	AccountID string       `json:"account_id"`
	AIKSeed   string       `json:"aik_seed"`
	AIKPublic string       `json:"aik_public"`
	Chain     []vectorLink `json:"chain"`
	DeviceE   vectorDevice `json:"existing_device"`
	DeviceN   vectorDevice `json:"new_device"`

	ENPrivate     string `json:"e_n_private"`
	ENPublic      string `json:"e_n_public"`
	EEPrivate     string `json:"e_e_private"`
	EEPublic      string `json:"e_e_public"`
	OfferNonce    string `json:"offer_nonce"`
	DeviceOffer   string `json:"device_offer"`
	OfferHash     string `json:"device_offer_hash"`
	Commitment    string `json:"commitment"`
	Statement     string `json:"account_statement"`
	StatementHash string `json:"account_statement_hash"`
	Transcript    string `json:"transcript_hash"`
	SharedSecret  string `json:"x25519_shared"`
	Digits        string `json:"digits"`
	PairingKey    string `json:"pairing_key"`

	DeviceKeys      string `json:"device_keys"`
	DeviceSignature string `json:"device_signature"`
	BindingTag      string `json:"binding_tag"`

	Secrets       string `json:"account_secrets"`
	SecretsInfo   string `json:"hpke_info"`
	SecretsAAD    string `json:"hpke_aad"`
	SealedSecrets string `json:"sealed_secrets"`
	// The same secrets sealed with another mailbox's associated data, for
	// the reject case that uses them.
	SealedOther string `json:"sealed_secrets_other_mailbox"`
	OtherAAD    string `json:"hpke_aad_other_mailbox"`
	Confirm     string `json:"confirm"`
	FinishedTag string `json:"finished_tag"`

	Steps   []step   `json:"steps"`
	Rejects []reject `json:"rejects"`
}

func describe(d device) vectorDevice {
	return vectorDevice{
		DeviceID: hex.EncodeToString(d.id), DSKSeed: hex.EncodeToString(d.dsk.Seed()), DSKPublic: hex.EncodeToString(pub(d.dsk)),
		DXKPrivate: hex.EncodeToString(d.dxk.Bytes()), DXKPublic: hex.EncodeToString(d.dxk.PublicKey().Bytes()),
	}
}

func pairingStep(arm int, body []byte) []byte { return msg(nil).bytes(arm, body) }

// Step arms of PairingStep. 4 is reserved.
const (
	armDeviceOffer    = 1
	armCommitment     = 2
	armKeyShare       = 3
	armDeviceBinding  = 5
	armAccountSecrets = 6
	armFinished       = 7
)

// BuildPairing builds every pairing vector. seal seals the account secrets;
// it is called first for the real secrets, then for the reject case with
// another mailbox's associated data.
func BuildPairing(seal sealer) PairingVectors {
	h := hex.EncodeToString
	mailbox := id("mailbox")
	otherMailbox := id("other mailbox")

	// The account, with the existing device E as its genesis device.
	accountID := id("account")
	aik := edKey("aik")
	e := newDevice("existing")
	ek, es := e.entry(accountID, pub(aik))
	genesisBody := msg(nil).bytes(1, pub(aik)).bytes(2, msg(nil).bytes(1, ek).bytes(2, es))
	genesis := newLink(aik, msg(nil).uint(1, 1).bytes(2, accountID).uint(5, uint64(baseTimeMs)).bytes(10, genesisBody))

	// Step 1: N commits to its offer M_N.
	n := newDevice("new")
	eN := xKey("e_n")
	nonce := seed("offer nonce")
	offer := msg(nil).bytes(1, n.id).bytes(2, pub(n.dsk)).bytes(3, n.dxk.PublicKey().Bytes()).
		bytes(4, eN.PublicKey().Bytes()).bytes(5, nonce)
	hN := sum(offer)
	commitment := sum(ctx(ctxPairCommit), offer)

	// Step 2: E's key share and account statement A, at the head it has
	// verified (genesis).
	eE := xKey("e_e")
	statement := msg(nil).bytes(1, accountID).bytes(2, pub(aik)).uint(3, 0).bytes(4, genesis.hash)
	hA := sum(statement)

	// Step 3, then the digits and the pairing key.
	serverID := sum(ctx(ctxServerID), []byte(origin))
	transcript := sum(ctx(ctxTranscript), serverID, mailbox, commitment, eE.PublicKey().Bytes(), hA, hN)
	digits := fmt.Sprintf("%06d", binary.BigEndian.Uint64(kdf(transcript, nil, infoDigits, 8))%1_000_000)
	shared, err := eN.ECDH(eE.PublicKey())
	if err != nil {
		panic(err)
	}
	key := kdf(shared, transcript, infoPairKey, 32)

	// Step 4: N's binding, tied to this pairing.
	nk, ns := n.entry(accountID, pub(aik))
	entry := msg(nil).bytes(1, nk).bytes(2, ns)
	bindingTag := mac(key, ctxPairBinding, mailbox, hN, hA, sum(nk), sum(ns))

	// Step 5: E appends the link adding N at head_seq + 1 and seals the
	// account secrets to e_N.
	add := newLink(aik, msg(nil).uint(1, 1).bytes(2, accountID).uint(3, 1).bytes(4, genesis.hash).
		uint(5, uint64(baseTimeMs+60_000)).bytes(11, msg(nil).bytes(1, entry)))
	secrets := msg(nil).bytes(1, accountID).bytes(2, aik.Seed()).bytes(3, xKey("axk").Bytes()).
		bytes(4, msg(nil).uint(1, 0).bytes(2, seed("ark/0"))).
		bytes(5, xKey("rxk").PublicKey().Bytes()).bytes(6, pub(edKey("rsk")))
	aad := append(append([]byte{}, mailbox...), hN...)
	sealed := seal(eN.PublicKey(), infoPairSecrets, aad, secrets)
	confirm := mac(key, ctxPairConfirm, mailbox, hN, hA, add.hash, sum(sealed))
	secretsStep := func(sealed, confirm []byte) []byte {
		return pairingStep(armAccountSecrets, msg(nil).bytes(1, add.hash).bytes(2, sealed).bytes(3, confirm))
	}

	// Step 6.
	finished := mac(key, ctxPairFinished, mailbox, hN, add.hash)

	// Rejects: values transplanted from another mailbox, or not matching
	// what was committed. Each must be refused at its step.
	otherAAD := append(append([]byte{}, otherMailbox...), hN...)
	sealedOther := seal(eN.PublicKey(), infoPairSecrets, otherAAD, secrets)
	changedOffer := msg(nil).bytes(1, n.id).bytes(2, pub(n.dsk)).bytes(3, n.dxk.PublicKey().Bytes()).
		bytes(4, eN.PublicKey().Bytes()).bytes(5, seed("another nonce"))
	rejects := []reject{
		{"offer_not_committed", "device_offer", "H(ctx(pair-commit) || offer) differs from the commitment",
			h(pairingStep(armDeviceOffer, msg(nil).bytes(1, changedOffer)))},
		{"binding_tag_other_mailbox", "device_binding", "tag computed with another mailbox id",
			h(pairingStep(armDeviceBinding, msg(nil).bytes(1, entry).bytes(2, mac(key, ctxPairBinding, otherMailbox, hN, hA, sum(nk), sum(ns)))))},
		{"binding_without_tag", "device_binding", "no tag: an entry signed for another pairing could be replayed",
			h(pairingStep(armDeviceBinding, msg(nil).bytes(1, entry)))},
		{"confirm_other_mailbox", "account_secrets", "confirm computed with another mailbox id",
			h(secretsStep(sealed, mac(key, ctxPairConfirm, otherMailbox, hN, hA, add.hash, sum(sealed))))},
		{"secrets_sealed_for_other_mailbox", "account_secrets", "confirm verifies, but HPKE open fails: sealed with another mailbox's associated data",
			h(secretsStep(sealedOther, mac(key, ctxPairConfirm, mailbox, hN, hA, add.hash, sum(sealedOther))))},
		{"finished_other_mailbox", "finished", "tag computed with another mailbox id",
			h(pairingStep(armFinished, msg(nil).bytes(1, mac(key, ctxPairFinished, otherMailbox, hN, add.hash))))},
	}

	return PairingVectors{
		Comment: "Pairing exchange vectors (spec/v1/pairing.md). Generated by spec/gen; do not edit.",
		Contexts: map[string]string{
			"pair_commit": ctxPairCommit, "pair_transcript": ctxTranscript, "pair_binding": ctxPairBinding,
			"pair_confirm": ctxPairConfirm, "pair_finished": ctxPairFinished,
			"pair_key_info": infoPairKey, "pair_digits_info": infoDigits, "pair_secrets_info": infoPairSecrets,
			"chain_link": ctxChainLink, "chain_link_hash": ctxChainLinkHash, "device_binding": ctxBinding,
			"server_id": ctxServerID,
		},
		Origin:        origin,
		ServerID:      h(serverID),
		MailboxID:     h(mailbox),
		MailboxText:   idText.EncodeToString(mailbox),
		QR:            "koda-cloud://pair?v=1&s=" + url.QueryEscape(origin) + "&m=" + idText.EncodeToString(mailbox),
		AccountID:     h(accountID),
		AIKSeed:       h(aik.Seed()),
		AIKPublic:     h(pub(aik)),
		Chain:         []vectorLink{{0, h(genesis.payload), h(genesis.signature), h(genesis.hash)}, {1, h(add.payload), h(add.signature), h(add.hash)}},
		DeviceE:       describe(e),
		DeviceN:       describe(n),
		ENPrivate:     h(eN.Bytes()),
		ENPublic:      h(eN.PublicKey().Bytes()),
		EEPrivate:     h(eE.Bytes()),
		EEPublic:      h(eE.PublicKey().Bytes()),
		OfferNonce:    h(nonce),
		DeviceOffer:   h(offer),
		OfferHash:     h(hN),
		Commitment:    h(commitment),
		Statement:     h(statement),
		StatementHash: h(hA),
		Transcript:    h(transcript),
		SharedSecret:  h(shared),
		Digits:        digits,
		PairingKey:    h(key),

		DeviceKeys:      h(nk),
		DeviceSignature: h(ns),
		BindingTag:      h(bindingTag),

		Secrets:       h(secrets),
		SecretsInfo:   infoPairSecrets,
		SecretsAAD:    h(aad),
		SealedSecrets: h(sealed),
		SealedOther:   h(sealedOther),
		OtherAAD:      h(otherAAD),
		Confirm:       h(confirm),
		FinishedTag:   h(finished),

		Steps: []step{
			{"new", "commitment", h(pairingStep(armCommitment, msg(nil).bytes(1, commitment)))},
			{"existing", "key_share", h(pairingStep(armKeyShare, msg(nil).bytes(1, eE.PublicKey().Bytes()).bytes(2, statement)))},
			{"new", "device_offer", h(pairingStep(armDeviceOffer, msg(nil).bytes(1, offer)))},
			{"new", "device_binding", h(pairingStep(armDeviceBinding, msg(nil).bytes(1, entry).bytes(2, bindingTag)))},
			{"existing", "account_secrets", h(secretsStep(sealed, confirm))},
			{"new", "finished", h(pairingStep(armFinished, msg(nil).bytes(1, finished)))},
		},
		Rejects: rejects,
	}
}
