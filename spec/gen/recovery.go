package gen

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

// Labels of spec/v1/recovery.md, "Keys".
const (
	infoRecoverySigning = "koda-cloud/v1/recovery-signing-key" // HKDF info
	infoRecoverySealing = "koda-cloud/v1/recovery-sealing-key" // HKDF info
	infoRecoveryBundle  = "koda-cloud/v1/recovery-bundle"      // HPKE info
	ctxRecoveryBundle   = "koda-cloud/v1/recovery-bundle"      // signature context
)

// wordListPath is BIP-39's English list, as core/ embeds it.
var wordListPath = filepath.Join("..", "..", "core", "src", "recovery", "english.txt")

func wordList() []string {
	b, err := os.ReadFile(wordListPath)
	if err != nil {
		panic(err)
	}
	return strings.Fields(string(b))
}

// recoveryWords spells a 32-byte key as 24 words: the key and the first
// byte of its SHA-256, read as 24 groups of 11 bits.
func recoveryWords(rk []byte) string {
	list := wordList()
	sum := sha256.Sum256(rk)
	bits := append(append([]byte{}, rk...), sum[0])
	words := make([]string, 24)
	for i := range 24 {
		idx := 0
		for b := range 11 {
			bit := i*11 + b
			idx = idx<<1 | int(bits[bit/8]>>(7-bit%8)&1)
		}
		words[i] = list[idx]
	}
	return strings.Join(words, " ")
}

// RecoveryVectors is spec/vectors/v1/recovery.json; spec/vectors/README.md
// documents each field.
type RecoveryVectors struct {
	Comment  string            `json:"comment"`
	Contexts map[string]string `json:"contexts"`

	WordListSHA256 string        `json:"word_list_sha256"`
	Words          []recoveryKey `json:"words"`
	BadWords       []badWords    `json:"bad_words"`

	AccountID string       `json:"account_id"`
	Chain     []vectorLink `json:"chain"`
	AIKSeed   string       `json:"aik_seed"`
	Secrets   string       `json:"account_secrets"`
	Contents  string       `json:"bundle_contents"`
	Signature string       `json:"bundle_signature"`
	Bundle    string       `json:"recovery_bundle"`
	BundleAAD string       `json:"hpke_aad"`
	Wrapped   string       `json:"wrapped_recovery_bundle"`
	Rejects   []bundleBad  `json:"rejects"`
}

type recoveryKey struct {
	RK         string `json:"recovery_key"`
	Words      string `json:"words"`
	RSKSeed    string `json:"rsk_seed"`
	RSKPublic  string `json:"rsk_public"`
	RXKPrivate string `json:"rxk_private"`
	RXKPublic  string `json:"rxk_public"`
}

type badWords struct {
	Name  string `json:"name"`
	Words string `json:"words"`
}

// bundleBad is a wrapped bundle a recovering device must refuse, at the
// step of recovery.md, "What the device does", that refuses it.
type bundleBad struct {
	Name    string `json:"name"`
	Reason  string `json:"reason"`
	Wrapped string `json:"wrapped_recovery_bundle"`
}

func describeRecovery(rk []byte) (recoveryKey, ed25519.PrivateKey, *ecdh.PrivateKey) {
	h := hex.EncodeToString
	rsk := ed25519.NewKeyFromSeed(kdf(rk, nil, infoRecoverySigning, 32))
	rxk, err := ecdh.X25519().NewPrivateKey(kdf(rk, nil, infoRecoverySealing, 32))
	if err != nil {
		panic(err)
	}
	return recoveryKey{
		RK: h(rk), Words: recoveryWords(rk), RSKSeed: h(rsk.Seed()), RSKPublic: h(pub(rsk)),
		RXKPrivate: h(rxk.Bytes()), RXKPublic: h(rxk.PublicKey().Bytes()),
	}, rsk, rxk
}

// BuildRecovery builds the recovery vectors, on the chain of pairing.json.
// seal is called for the valid bundle, then for each reject, in order.
func BuildRecovery(seal sealer) RecoveryVectors {
	h := hex.EncodeToString
	zero, _, _ := describeRecovery(make([]byte, 32))
	sevens, _, _ := describeRecovery([]byte(strings.Repeat("\x7f", 32)))
	main, rsk, rxk := describeRecovery(seed("recovery key"))

	words := strings.Fields(main.Words)
	swapped := append([]string{}, words...)
	swapped[23] = words[0]
	bad := []badWords{
		{"twenty_three_words", strings.Join(words[:23], " ")},
		{"wrong_checksum", strings.Join(swapped, " ")},
		{"not_a_word", strings.Join(append(append([]string{}, words[:23]...), "koda"), " ")},
	}

	accountID, aik, _, _, genesis, add := pairingChain()
	secrets := msg(nil).bytes(1, accountID).bytes(2, aik.Seed()).bytes(3, xKey("axk").Bytes()).
		bytes(4, msg(nil).uint(1, 0).bytes(2, seed("ark/0"))).
		bytes(5, rxk.PublicKey().Bytes()).bytes(6, pub(rsk))
	bundleOf := func(account []byte, headSeq uint64, headHash []byte, signer ed25519.PrivateKey) (contents, signature, bundle []byte) {
		contents = msg(nil).bytes(1, account).uint(2, headSeq).bytes(3, headHash).bytes(4, secrets)
		signature = sign(signer, ctxRecoveryBundle, contents)
		return contents, signature, msg(nil).bytes(1, contents).bytes(2, signature)
	}
	contents, signature, bundle := bundleOf(accountID, 1, add.hash, aik)
	wrapped := seal(rxk.PublicKey(), infoRecoveryBundle, accountID, bundle)

	_, _, byOther := bundleOf(accountID, 1, add.hash, edKey("another aik"))
	_, _, notInChain := bundleOf(accountID, 1, seed("another head"), aik)
	rejects := []bundleBad{
		{"sealed_for_another_account", "sealed with another account id as associated data", h(seal(rxk.PublicKey(), infoRecoveryBundle, id("another account"), bundle))},
		{"signed_by_another_key", "signed by a key that is not the AIK in force", h(seal(rxk.PublicKey(), infoRecoveryBundle, accountID, byOther))},
		{"head_not_in_the_chain", "names a head hash the chain does not have", h(seal(rxk.PublicKey(), infoRecoveryBundle, accountID, notInChain))},
	}

	sum := sha256.Sum256([]byte(strings.Join(wordList(), "\n") + "\n"))
	return RecoveryVectors{
		Comment: "Recovery key, words and bundle vectors (spec/v1/recovery.md, \"Keys\"). Generated by spec/gen; do not edit.",
		Contexts: map[string]string{
			"recovery_signing_key": infoRecoverySigning, "recovery_sealing_key": infoRecoverySealing,
			"recovery_bundle_info": infoRecoveryBundle, "recovery_bundle": ctxRecoveryBundle,
		},
		WordListSHA256: h(sum[:]),
		Words:          []recoveryKey{zero, sevens, main},
		BadWords:       bad,
		AccountID:      h(accountID),
		Chain:          []vectorLink{{0, h(genesis.payload), h(genesis.signature), h(genesis.hash)}, {1, h(add.payload), h(add.signature), h(add.hash)}},
		AIKSeed:        h(aik.Seed()),
		Secrets:        h(secrets),
		Contents:       h(contents),
		Signature:      h(signature),
		Bundle:         h(bundle),
		BundleAAD:      h(accountID),
		Wrapped:        h(wrapped),
		Rejects:        rejects,
	}
}
