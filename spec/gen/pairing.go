package gen

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
)

// Contexts of spec/v1/pairing.md, "The exchange". Every one is followed by
// 0x00 where it is used.
const (
	ctxPairKey      = "koda-cloud/v1/pair-key"
	ctxPairDevice   = "koda-cloud/v1/pair-device"
	ctxPairAccount  = "koda-cloud/v1/pair-account"
	ctxPairCommit   = "koda-cloud/v1/pair-commit"
	ctxTranscript   = "koda-cloud/v1/pair-transcript"
	ctxDigits       = "koda-cloud/v1/pair-digits"
	ctxPairSecrets  = "koda-cloud/v1/pair-secrets"
	ctxPairConfirm  = "koda-cloud/v1/pair-confirm"
	ctxPairFinished = "koda-cloud/v1/pair-finished"

	// From spec/v1/signatures.md and chain.md.
	ctxChainLink     = "koda-cloud/v1/chain-link"
	ctxChainLinkHash = "koda-cloud/v1/chain-link-hash"
	ctxBinding       = "koda-cloud/v1/device-binding"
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

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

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

// entry is the device's DeviceEntry, bound to an account and its AIK.
func (d device) entry(accountID, aikPublic []byte) []byte {
	dk := d.keys()
	sig := sign(d.dsk, ctxBinding, append(append(append([]byte{}, accountID...), aikPublic...), dk...))
	return msg(nil).bytes(1, dk).bytes(2, sig)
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

type flow struct {
	Name  string `json:"name"`
	QR    string `json:"qr,omitempty"`
	Key   string `json:"pairing_key"`
	Steps []step `json:"steps"`
	// Per-flow tags.
	DeviceTag   string `json:"device_tag,omitempty"`
	AccountTag  string `json:"account_tag,omitempty"`
	Confirm     string `json:"confirm"`
	FinishedTag string `json:"finished_tag"`
}

type numeric struct {
	EphemeralPrivate string `json:"e_e_private"`
	EphemeralPublic  string `json:"e_e_public"`
	Commitment       string `json:"commitment"`
	Transcript       string `json:"transcript_hash"`
	SharedSecret     string `json:"x25519_shared"`
	Digits           string `json:"digits"`
}

type vectorLink struct {
	Seq           uint64 `json:"seq"`
	SignedPayload string `json:"signed_payload"`
	Signature     string `json:"signature"`
	LinkHash      string `json:"link_hash"`
}

// PairingVectors is spec/vectors/v1/pairing.json; spec/vectors/README.md
// documents each field.
type PairingVectors struct {
	Comment  string            `json:"comment"`
	Contexts map[string]string `json:"contexts"`
	Origin   string            `json:"origin"`

	MailboxID     string `json:"mailbox_id"`
	PairingSecret string `json:"pairing_secret"`

	AccountID     string       `json:"account_id"`
	AIKSeed       string       `json:"aik_seed"`
	AIKPublic     string       `json:"aik_public"`
	Chain         []vectorLink `json:"chain"`
	DeviceE       vectorDevice `json:"existing_device"`
	DeviceN       vectorDevice `json:"new_device"`
	ENPrivate     string       `json:"e_n_private"`
	ENPublic      string       `json:"e_n_public"`
	DeviceOffer   string       `json:"device_offer"`
	OfferHash     string       `json:"device_offer_hash"`
	Statement     string       `json:"account_statement"`
	StatementHash string       `json:"account_statement_hash"`
	AIKHash       string       `json:"aik_hash"`
	DeviceEntry   string       `json:"device_entry"`

	Secrets       string `json:"account_secrets"`
	SecretsInfo   string `json:"hpke_info"`
	SecretsAAD    string `json:"hpke_aad"`
	SealedSecrets string `json:"sealed_secrets"`

	Numeric numeric `json:"digits_flow"`
	Flows   []flow  `json:"flows"`
}

type vectorDevice struct {
	DeviceID   string `json:"device_id"`
	DSKSeed    string `json:"dsk_seed"`
	DSKPublic  string `json:"dsk_public"`
	DXKPrivate string `json:"dxk_private"`
	DXKPublic  string `json:"dxk_public"`
}

func describe(d device) vectorDevice {
	return vectorDevice{
		DeviceID: hex.EncodeToString(d.id), DSKSeed: hex.EncodeToString(d.dsk.Seed()), DSKPublic: hex.EncodeToString(pub(d.dsk)),
		DXKPrivate: hex.EncodeToString(d.dxk.Bytes()), DXKPublic: hex.EncodeToString(d.dxk.PublicKey().Bytes()),
	}
}

func pairingStep(arm int, body []byte) []byte { return msg(nil).bytes(arm, body) }

// Step arms of PairingStep.
const (
	armDeviceOffer    = 1
	armCommitment     = 2
	armKeyShare       = 3
	armAccountOffer   = 4
	armDeviceBinding  = 5
	armAccountSecrets = 6
	armFinished       = 7
)

// BuildPairing builds every pairing vector. seal seals the account secrets.
func BuildPairing(seal sealer) PairingVectors {
	h := hex.EncodeToString
	mailbox := id("mailbox")
	secret := seed("pairing-secret")

	// The account, with the existing device E as its genesis device.
	accountID := id("account")
	aik := edKey("aik")
	e := newDevice("existing")
	genesisBody := msg(nil).bytes(1, pub(aik)).bytes(2, e.entry(accountID, pub(aik)))
	genesis := newLink(aik, msg(nil).uint(1, 1).bytes(2, accountID).uint(5, uint64(baseTimeMs)).bytes(10, genesisBody))

	// N's keys and opening message M_N.
	n := newDevice("new")
	eN := xKey("e_n")
	offer := msg(nil).bytes(1, n.id).bytes(2, pub(n.dsk)).bytes(3, n.dxk.PublicKey().Bytes()).bytes(4, eN.PublicKey().Bytes())
	hN := sum(offer)

	// E's account statement A, at the head it verified (genesis).
	statement := msg(nil).bytes(1, accountID).bytes(2, pub(aik)).uint(3, 0).bytes(4, genesis.hash)
	hA := sum(statement)

	// N's entry, and the link E appends with it.
	entry := n.entry(accountID, pub(aik))
	add := newLink(aik, msg(nil).uint(1, 1).bytes(2, accountID).uint(3, 1).bytes(4, genesis.hash).
		uint(5, uint64(baseTimeMs+60_000)).bytes(11, msg(nil).bytes(1, entry)))

	// The account secrets, sealed to e_N.
	axk := xKey("axk")
	secrets := msg(nil).bytes(1, accountID).bytes(2, aik.Seed()).bytes(3, axk.Bytes()).
		bytes(4, msg(nil).uint(1, 0).bytes(2, seed("ark/0"))).
		bytes(5, xKey("rxk").PublicKey().Bytes()).bytes(6, pub(edKey("rsk")))
	aad := append(append([]byte{}, mailbox...), hN...)
	sealed := seal(eN.PublicKey(), ctxPairSecrets, aad, secrets)

	mailboxText := idText.EncodeToString(mailbox)
	qr := func(param string, v []byte) string {
		return "koda-cloud://pair?v=1&s=" + url.QueryEscape(origin) + "&m=" + mailboxText + "&" + param + "=" + b64(v) + "#" + b64(secret)
	}

	// The two camera flows share the pairing key from the secret.
	camKey := kdf(secret, nil, ctxPairKey, 32)
	accountTag := mac(camKey, ctxPairAccount, mailbox, hN, hA)
	deviceTag := mac(camKey, ctxPairDevice, mailbox, hN)

	// The digits flow.
	eE := xKey("e_e")
	commitment := sum(ctx(ctxPairCommit), offer)
	transcript := sum(ctx(ctxTranscript), mailbox, commitment, eE.PublicKey().Bytes(), hA, hN)
	shared, err := eN.ECDH(eE.PublicKey())
	if err != nil {
		panic(err)
	}
	digitBytes := kdf(transcript, nil, ctxDigits, 8)
	digits := fmt.Sprintf("%06d", binary.BigEndian.Uint64(digitBytes)%1_000_000)
	numKey := kdf(shared, transcript, ctxPairKey, 32)

	secretsStep := func(key []byte) ([]byte, []byte) {
		confirm := mac(key, ctxPairConfirm, mailbox, hN, hA, add.hash, sum(sealed))
		return pairingStep(armAccountSecrets, msg(nil).bytes(1, add.hash).bytes(2, sealed).bytes(3, confirm)), confirm
	}
	finishedStep := func(key []byte) ([]byte, []byte) {
		tag := mac(key, ctxPairFinished, mailbox, hN, add.hash)
		return pairingStep(armFinished, msg(nil).bytes(1, tag)), tag
	}
	binding := pairingStep(armDeviceBinding, msg(nil).bytes(1, entry))

	camSecrets, camConfirm := secretsStep(camKey)
	camFinished, camFinishedTag := finishedStep(camKey)
	numSecrets, numConfirm := secretsStep(numKey)
	numFinished, numFinishedTag := finishedStep(numKey)

	accountOffer := pairingStep(armAccountOffer, msg(nil).bytes(1, statement).bytes(2, accountTag))
	flows := []flow{
		{
			Name: "new_device_shows", QR: qr("d", hN), Key: h(camKey), AccountTag: h(accountTag),
			Confirm: h(camConfirm), FinishedTag: h(camFinishedTag),
			Steps: []step{
				{"new", "device_offer", h(pairingStep(armDeviceOffer, msg(nil).bytes(1, offer)))},
				{"existing", "account_offer", h(accountOffer)},
				{"new", "device_binding", h(binding)},
				{"existing", "account_secrets", h(camSecrets)},
				{"new", "finished", h(camFinished)},
			},
		},
		{
			Name: "existing_device_shows", QR: qr("a", sum(pub(aik))), Key: h(camKey), DeviceTag: h(deviceTag),
			AccountTag: h(accountTag), Confirm: h(camConfirm), FinishedTag: h(camFinishedTag),
			Steps: []step{
				{"new", "device_offer", h(pairingStep(armDeviceOffer, msg(nil).bytes(1, offer).bytes(2, deviceTag)))},
				{"existing", "account_offer", h(accountOffer)},
				{"new", "device_binding", h(binding)},
				{"existing", "account_secrets", h(camSecrets)},
				{"new", "finished", h(camFinished)},
			},
		},
		{
			Name: "digits", Key: h(numKey), Confirm: h(numConfirm), FinishedTag: h(numFinishedTag),
			Steps: []step{
				{"new", "commitment", h(pairingStep(armCommitment, msg(nil).bytes(1, commitment)))},
				{"existing", "key_share", h(pairingStep(armKeyShare, msg(nil).bytes(1, eE.PublicKey().Bytes()).bytes(2, statement)))},
				{"new", "device_offer", h(pairingStep(armDeviceOffer, msg(nil).bytes(1, offer)))},
				{"new", "device_binding", h(binding)},
				{"existing", "account_secrets", h(numSecrets)},
				{"new", "finished", h(numFinished)},
			},
		},
	}

	return PairingVectors{
		Comment: "Pairing exchange vectors (spec/v1/pairing.md). Generated by spec/gen; do not edit.",
		Contexts: map[string]string{
			"pair_key": ctxPairKey, "pair_device": ctxPairDevice, "pair_account": ctxPairAccount,
			"pair_commit": ctxPairCommit, "pair_transcript": ctxTranscript, "pair_digits": ctxDigits,
			"pair_secrets": ctxPairSecrets, "pair_confirm": ctxPairConfirm, "pair_finished": ctxPairFinished,
			"chain_link": ctxChainLink, "chain_link_hash": ctxChainLinkHash, "device_binding": ctxBinding,
		},
		Origin:        origin,
		MailboxID:     h(mailbox),
		PairingSecret: h(secret),
		AccountID:     h(accountID),
		AIKSeed:       h(aik.Seed()),
		AIKPublic:     h(pub(aik)),
		Chain: []vectorLink{
			{0, h(genesis.payload), h(genesis.signature), h(genesis.hash)},
			{1, h(add.payload), h(add.signature), h(add.hash)},
		},
		DeviceE:       describe(e),
		DeviceN:       describe(n),
		ENPrivate:     h(eN.Bytes()),
		ENPublic:      h(eN.PublicKey().Bytes()),
		DeviceOffer:   h(offer),
		OfferHash:     h(hN),
		Statement:     h(statement),
		StatementHash: h(hA),
		AIKHash:       h(sum(pub(aik))),
		DeviceEntry:   h(entry),
		Secrets:       h(secrets),
		SecretsInfo:   ctxPairSecrets,
		SecretsAAD:    h(aad),
		SealedSecrets: h(sealed),
		Numeric: numeric{
			EphemeralPrivate: h(eE.Bytes()), EphemeralPublic: h(eE.PublicKey().Bytes()),
			Commitment: h(commitment), Transcript: h(transcript), SharedSecret: h(shared), Digits: digits,
		},
		Flows: flows,
	}
}
