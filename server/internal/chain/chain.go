// Package chain verifies device-chain links (security.md section 4,
// spec/v1/chain.md).
//
// The server checks every link it stores, so an honest server never hands a
// client a link the client would reject. That check is not what protects the
// account: every device verifies the chain from genesis itself, and the server
// cannot produce a valid link because it does not hold the AIK. What the
// server check adds is that only an AIK-signed link ever admits a device key
// to the server's own authentication (CLAUDE.md invariant 2).
//
// This package is pure: it reads state through the Ledger interface and never
// writes. The store applies an accepted link inside the same transaction that
// read the state.
package chain

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"

	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/sig"
	"github.com/Ivorisnoob/koda-cloud/server/internal/strictpb"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

const (
	// ProtocolVersion is the only version a v1 link may carry.
	ProtocolVersion = 1
	// HashSize is the size of a link hash.
	HashSize = sha256.Size
	// MaxLinks bounds the number of links in one chain that are not
	// removals. Every device verifies the chain from genesis, so the chain's
	// length is work for every device; removals stay possible beyond the cap
	// so an account can always take a device away.
	MaxLinks = 10000
	// MaxActiveDevices bounds an account's active devices whatever its plan
	// or a recovery grant allows, so every removal's key updates, one per
	// remaining device, fit in one request (spec/v1/keys.md).
	MaxActiveDevices = 1000
	// hashContext separates link hashes from every other SHA-256 use.
	hashContext = "koda-cloud/v1/chain-link-hash"
)

// Kind is the type of a link.
type Kind int

const (
	KindGenesis Kind = iota + 1
	KindAddDevice
	KindRemoveDevice
	KindRotateEpoch
	KindRenameDevice
)

func (k Kind) String() string {
	switch k {
	case KindGenesis:
		return "genesis"
	case KindAddDevice:
		return "add_device"
	case KindRemoveDevice:
		return "remove_device"
	case KindRotateEpoch:
		return "rotate_epoch"
	case KindRenameDevice:
		return "rename_device"
	}
	return "unknown"
}

// ChangesSecrets reports whether a link of kind k changes the account
// secrets that the wrapped recovery bundle holds (a new epoch key, and for a
// removal a new AIK). Such a link is appended together with the re-sealed
// bundle (docs/security.md section 10).
func ChangesSecrets(k Kind) bool {
	return k == KindRemoveDevice || k == KindRotateEpoch
}

// Hash is a link hash.
type Hash [HashSize]byte

// Device is a device's public keys as admitted by a link.
type Device struct {
	ID  ids.ID
	DSK []byte // Ed25519, checked
	DXK []byte // X25519, checked
}

// Link is a verified link.
type Link struct {
	AccountID ids.ID
	Seq       uint64
	Hash      Hash
	Kind      Kind
	Payload   []byte // the exact signed bytes
	Signature []byte
	CreatedMs int64

	AIK          []byte  // genesis only
	Device       *Device // genesis and add_device
	TargetDevice ids.ID  // remove_device and rename_device
	NewEpoch     uint64  // remove_device and rotate_epoch
	NewAIK       []byte  // remove_device: the AIK every later link is signed by
}

// LinkHash returns SHA-256(context || 0x00 || payload).
func LinkHash(payload []byte) Hash {
	h := sha256.New()
	h.Write([]byte(hashContext))
	h.Write([]byte{0})
	h.Write(payload)
	var out Hash
	h.Sum(out[:0])
	return out
}

// Head is the state of an account's chain that a new link is checked against.
type Head struct {
	AccountID ids.ID
	Seq       uint64
	Hash      Hash
	// AIK is the key in force: the one that must sign the next link. It
	// changes with every remove_device.
	AIK   []byte
	Epoch uint64
	// Submitter is the device whose session submits the link, when the
	// server knows it; otherwise the zero id, which is never a device id.
	// A device may not submit its own removal: whoever writes a removal
	// learns the new AIK, which is exactly what the removed device must not
	// have.
	Submitter ids.ID
}

// DeviceState is what the server knows about a device id.
type DeviceState int

const (
	DeviceUnknown DeviceState = iota
	DeviceActive
	DeviceRemoved
)

// Ledger is the read side of the store as seen inside the append
// transaction.
type Ledger interface {
	// Device reports the state of a device id anywhere on the server, and
	// whether it belongs to the account being appended to.
	Device(ctx context.Context, id ids.ID) (state DeviceState, sameAccount bool, err error)
	// DSKInUse reports whether a device signing key is already listed for
	// any device on the server.
	DSKInUse(ctx context.Context, dsk []byte) (bool, error)
	// DXKInUse is the same for device exchange keys. Exchange keys are not
	// covered by the proof of possession, so reuse is refused outright: a
	// removed device must never share a key that new epochs are sealed to.
	DXKInUse(ctx context.Context, dxk []byte) (bool, error)
	// ActiveDevices counts the account's active devices.
	ActiveDevices(ctx context.Context) (int, error)
	// LinkHash returns the hash of the account's stored link at seq.
	LinkHash(ctx context.Context, seq uint64) (Hash, bool, error)
	// AIKUsed reports whether a key has been an AIK of this account at any
	// point, the current one included.
	AIKUsed(ctx context.Context, aik []byte) (bool, error)
	// SignerAIK returns the AIK that signed the account's link at seq: the
	// one in force when that link was appended.
	SignerAIK(ctx context.Context, seq uint64) ([]byte, bool, error)
}

func malformed(reason string) error { return apierr.New(apierr.Malformed, reason) }
func conflict(reason string) error  { return apierr.New(apierr.ChainConflict, reason) }
func badSig(reason string) error    { return apierr.New(apierr.BadSignature, reason) }

var unmarshal = proto.UnmarshalOptions{RecursionLimit: strictpb.MaxDepth}

// checkEnvelope bounds a link's parts before anything reads them.
func checkEnvelope(l *cloudv1.ChainLink) error {
	if l == nil {
		return malformed("no link")
	}
	if len(l.GetSignedPayload()) > MaxPayloadSize {
		return apierr.New(apierr.TooLarge, "payload too large")
	}
	if len(l.GetSignedPayload()) == 0 {
		return malformed("empty payload")
	}
	if len(l.GetSignature()) != sig.SignatureSize {
		return malformed("signature size")
	}
	return nil
}

// decodePayload strictly decodes a signed payload.
func decodePayload(b []byte) (*cloudv1.ChainLinkPayload, error) {
	if err := strictpb.Validate(b, payloadSchema); err != nil {
		return nil, malformed(err.Error())
	}
	if !strictpb.OneofSet(b, payloadSchema, "body") {
		return nil, malformed("no body")
	}
	var p cloudv1.ChainLinkPayload
	if err := unmarshal.Unmarshal(b, &p); err != nil {
		return nil, malformed("decode")
	}
	if p.GetProtocolVersion() != ProtocolVersion {
		return nil, malformed("protocol version")
	}
	if len(p.GetAccountId()) != ids.Size {
		return nil, malformed("account id size")
	}
	return &p, nil
}

// BindingMessage is what a device's DSK signs to prove possession:
// account_id (16) || aik_public (32) || device_keys.
func BindingMessage(accountID ids.ID, aik, deviceKeys []byte) []byte {
	out := make([]byte, 0, ids.Size+len(aik)+len(deviceKeys))
	out = append(out, accountID[:]...)
	out = append(out, aik...)
	return append(out, deviceKeys...)
}

// HandoverMessage is the AIK hand-over statement that a removal's outgoing
// and new AIK both sign: account_id (16) || seq (8, big endian) ||
// prev_hash (32) || outgoing aik (32) || new aik (32).
func HandoverMessage(accountID ids.ID, seq uint64, prev Hash, oldAIK, newAIK []byte) []byte {
	out := make([]byte, 0, ids.Size+8+HashSize+len(oldAIK)+len(newAIK))
	out = append(out, accountID[:]...)
	out = binary.BigEndian.AppendUint64(out, seq)
	out = append(out, prev[:]...)
	out = append(out, oldAIK...)
	return append(out, newAIK...)
}

// verifyDevice checks a device entry: its keys, and its proof of possession
// bound to this account and AIK.
func verifyDevice(accountID ids.ID, aik []byte, e *cloudv1.DeviceEntry) (*Device, error) {
	if e == nil {
		return nil, malformed("no device")
	}
	raw := e.GetDeviceKeys()
	var k cloudv1.DeviceKeys
	if err := unmarshal.Unmarshal(raw, &k); err != nil {
		return nil, malformed("device keys")
	}
	id, err := ids.FromBytes(k.GetDeviceId())
	if err != nil || id.IsZero() {
		return nil, malformed("device id")
	}
	if err := sig.CheckPublicKey(k.GetDskPublic()); err != nil {
		return nil, malformed("dsk: " + err.Error())
	}
	if err := sig.CheckX25519(k.GetDxkPublic()); err != nil {
		return nil, malformed("dxk: " + err.Error())
	}
	if bytes.Equal(k.GetDskPublic(), aik) {
		return nil, malformed("dsk equals aik")
	}
	if !sig.Verify(k.GetDskPublic(), sig.ContextDeviceBinding, BindingMessage(accountID, aik, raw), e.GetDeviceSignature()) {
		return nil, badSig("device binding")
	}
	return &Device{ID: id, DSK: bytes.Clone(k.GetDskPublic()), DXK: bytes.Clone(k.GetDxkPublic())}, nil
}

// VerifyGenesis checks link 0 of a new account.
//
// The AIK that verifies a genesis link is inside it, so this is the one place
// a payload is decoded before its signature is checked: strictly, within the
// size bound, and nothing is acted on until the signature verifies.
func VerifyGenesis(accountID ids.ID, l *cloudv1.ChainLink) (*Link, error) {
	if err := checkEnvelope(l); err != nil {
		return nil, err
	}
	payload := l.GetSignedPayload()
	p, err := decodePayload(payload)
	if err != nil {
		return nil, err
	}
	g := p.GetGenesis()
	if g == nil {
		return nil, malformed("not a genesis link")
	}
	if p.GetSeq() != 0 || len(p.GetPrevHash()) != 0 {
		return nil, malformed("genesis seq or prev hash")
	}
	if !bytes.Equal(p.GetAccountId(), accountID[:]) {
		return nil, malformed("account id mismatch")
	}
	aik := g.GetAikPublic()
	if err := sig.CheckPublicKey(aik); err != nil {
		return nil, malformed("aik: " + err.Error())
	}
	if !sig.Verify(aik, sig.ContextChainLink, payload, l.GetSignature()) {
		return nil, badSig("genesis signature")
	}
	dev, err := verifyDevice(accountID, aik, g.GetDevice())
	if err != nil {
		return nil, err
	}
	return &Link{
		AccountID: accountID,
		Seq:       0,
		Hash:      LinkHash(payload),
		Kind:      KindGenesis,
		Payload:   bytes.Clone(payload),
		Signature: bytes.Clone(l.GetSignature()),
		CreatedMs: p.GetCreatedMs(),
		AIK:       bytes.Clone(aik),
		Device:    dev,
	}, nil
}

// Result is the outcome of VerifyAppend.
type Result struct {
	Link *Link
	// Duplicate is true when the identical link is already stored at its
	// seq: an authenticated retry. Nothing should be written.
	Duplicate bool
}

// VerifyAppend checks a link against the head of an account's chain.
// deviceLimit is the account's plan limit on active devices.
func VerifyAppend(ctx context.Context, head Head, l *cloudv1.ChainLink, deviceLimit int, led Ledger) (*Result, error) {
	if err := checkEnvelope(l); err != nil {
		return nil, err
	}
	payload := l.GetSignedPayload()
	// The signature is verified over the received bytes before they are
	// decoded (CLAUDE.md invariant 8).
	if !sig.Verify(head.AIK, sig.ContextChainLink, payload, l.GetSignature()) {
		return verifyEarlierRetry(ctx, head, l, led)
	}
	p, err := decodePayload(payload)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(p.GetAccountId(), head.AccountID[:]) {
		return nil, conflict("account id mismatch")
	}
	link := &Link{
		AccountID: head.AccountID,
		Seq:       p.GetSeq(),
		Hash:      LinkHash(payload),
		Payload:   bytes.Clone(payload),
		Signature: bytes.Clone(l.GetSignature()),
		CreatedMs: p.GetCreatedMs(),
	}

	// A retry of a link already stored: authenticated above, so it is
	// safe to answer success without repeating any effect.
	if link.Seq <= head.Seq {
		stored, ok, err := led.LinkHash(ctx, link.Seq)
		if err != nil {
			return nil, err
		}
		if ok && subtle.ConstantTimeCompare(stored[:], link.Hash[:]) == 1 {
			link.Kind = kindOf(p)
			return &Result{Link: link, Duplicate: true}, nil
		}
		return nil, conflict("seq already taken")
	}
	if link.Seq != head.Seq+1 {
		return nil, conflict("seq gap")
	}
	if subtle.ConstantTimeCompare(p.GetPrevHash(), head.Hash[:]) != 1 {
		return nil, conflict("prev hash")
	}

	switch b := p.GetBody().(type) {
	case *cloudv1.ChainLinkPayload_Genesis:
		return nil, conflict("second genesis")

	case *cloudv1.ChainLinkPayload_AddDevice:
		link.Kind = KindAddDevice
		if link.Seq >= MaxLinks {
			return nil, apierr.Limited("chain_links")
		}
		dev, err := verifyDevice(head.AccountID, head.AIK, b.AddDevice.GetDevice())
		if err != nil {
			return nil, err
		}
		wasAIK, err := led.AIKUsed(ctx, dev.DSK)
		if err != nil {
			return nil, err
		}
		if wasAIK {
			return nil, conflict("dsk was an aik of this account")
		}
		state, _, err := led.Device(ctx, dev.ID)
		if err != nil {
			return nil, err
		}
		if state != DeviceUnknown {
			return nil, conflict("device id already used")
		}
		inUse, err := led.DSKInUse(ctx, dev.DSK)
		if err != nil {
			return nil, err
		}
		if inUse {
			return nil, conflict("dsk already used")
		}
		inUse, err = led.DXKInUse(ctx, dev.DXK)
		if err != nil {
			return nil, err
		}
		if inUse {
			return nil, conflict("dxk already used")
		}
		active, err := led.ActiveDevices(ctx)
		if err != nil {
			return nil, err
		}
		if active >= deviceLimit || active >= MaxActiveDevices {
			return nil, apierr.Limited("devices")
		}
		link.Device = dev

	case *cloudv1.ChainLinkPayload_RemoveDevice:
		link.Kind = KindRemoveDevice
		id, err := ids.FromBytes(b.RemoveDevice.GetDeviceId())
		if err != nil {
			return nil, malformed("device id")
		}
		if err := requireActive(ctx, led, id); err != nil {
			return nil, err
		}
		active, err := led.ActiveDevices(ctx)
		if err != nil {
			return nil, err
		}
		if active <= 1 {
			return nil, conflict("last device")
		}
		if b.RemoveDevice.GetNewEpoch() != head.Epoch+1 {
			return nil, conflict("epoch")
		}
		newAIK, err := verifyHandover(ctx, head, link.Seq, b.RemoveDevice, led)
		if err != nil {
			return nil, err
		}
		if id == head.Submitter {
			return nil, conflict("a device cannot remove itself")
		}
		link.TargetDevice = id
		link.NewEpoch = head.Epoch + 1
		link.NewAIK = newAIK

	case *cloudv1.ChainLinkPayload_RotateEpoch:
		link.Kind = KindRotateEpoch
		if link.Seq >= MaxLinks {
			return nil, apierr.Limited("chain_links")
		}
		if b.RotateEpoch.GetEpoch() != head.Epoch+1 {
			return nil, conflict("epoch")
		}
		link.NewEpoch = head.Epoch + 1

	case *cloudv1.ChainLinkPayload_RenameDevice:
		link.Kind = KindRenameDevice
		if link.Seq >= MaxLinks {
			return nil, apierr.Limited("chain_links")
		}
		id, err := ids.FromBytes(b.RenameDevice.GetDeviceId())
		if err != nil {
			return nil, malformed("device id")
		}
		if err := requireActive(ctx, led, id); err != nil {
			return nil, err
		}
		link.TargetDevice = id

	default:
		return nil, malformed("no body")
	}
	return &Result{Link: link}, nil
}

// verifyHandover checks a removal's hand-over to a new AIK and returns the
// new key.
func verifyHandover(ctx context.Context, head Head, seq uint64, rd *cloudv1.RemoveDevice, led Ledger) ([]byte, error) {
	newAIK := rd.GetNewAikPublic()
	if err := sig.CheckPublicKey(newAIK); err != nil {
		return nil, malformed("new aik: " + err.Error())
	}
	msg := HandoverMessage(head.AccountID, seq, head.Hash, head.AIK, newAIK)
	if !sig.Verify(head.AIK, sig.ContextAIKHandover, msg, rd.GetHandoverSignature()) {
		return nil, badSig("aik handover")
	}
	if !sig.Verify(newAIK, sig.ContextAIKPossession, msg, rd.GetPossessionSignature()) {
		return nil, badSig("aik possession")
	}
	// A key this account has had before may be held by a removed device:
	// handing back to it would undo that removal.
	used, err := led.AIKUsed(ctx, newAIK)
	if err != nil {
		return nil, err
	}
	if used || bytes.Equal(newAIK, head.AIK) {
		return nil, conflict("aik used before")
	}
	isDevice, err := led.DSKInUse(ctx, newAIK)
	if err != nil {
		return nil, err
	}
	if isDevice {
		return nil, conflict("aik is a device key")
	}
	return bytes.Clone(newAIK), nil
}

// verifyEarlierRetry handles a link that does not verify under the AIK in
// force. The only such link accepted is an identical retry of one stored
// before a hand-over, signed by the AIK in force at that time. The payload is
// decoded, strictly and within the size already checked, only to learn its
// seq; nothing in it is acted on unless it verifies under the AIK that signed
// the stored link at that seq, and then only to answer success with no
// effect.
func verifyEarlierRetry(ctx context.Context, head Head, l *cloudv1.ChainLink, led Ledger) (*Result, error) {
	payload := l.GetSignedPayload()
	p, err := decodePayload(payload)
	if err != nil || p.GetSeq() > head.Seq || !bytes.Equal(p.GetAccountId(), head.AccountID[:]) {
		return nil, badSig("link signature")
	}
	signer, ok, err := led.SignerAIK(ctx, p.GetSeq())
	if err != nil {
		return nil, err
	}
	if !ok || bytes.Equal(signer, head.AIK) || !sig.Verify(signer, sig.ContextChainLink, payload, l.GetSignature()) {
		return nil, badSig("link signature")
	}
	link := &Link{
		AccountID: head.AccountID,
		Seq:       p.GetSeq(),
		Hash:      LinkHash(payload),
		Kind:      kindOf(p),
		Payload:   bytes.Clone(payload),
		Signature: bytes.Clone(l.GetSignature()),
		CreatedMs: p.GetCreatedMs(),
	}
	stored, ok, err := led.LinkHash(ctx, link.Seq)
	if err != nil {
		return nil, err
	}
	if ok && subtle.ConstantTimeCompare(stored[:], link.Hash[:]) == 1 {
		return &Result{Link: link, Duplicate: true}, nil
	}
	// Signed by a key that was in force at that seq, but not the stored
	// link: a fork attempted by a holder of a handed-over key.
	return nil, conflict("seq already taken")
}

func requireActive(ctx context.Context, led Ledger, id ids.ID) error {
	state, same, err := led.Device(ctx, id)
	if err != nil {
		return err
	}
	if state != DeviceActive || !same {
		return conflict("device not active in this account")
	}
	return nil
}

func kindOf(p *cloudv1.ChainLinkPayload) Kind {
	switch p.GetBody().(type) {
	case *cloudv1.ChainLinkPayload_Genesis:
		return KindGenesis
	case *cloudv1.ChainLinkPayload_AddDevice:
		return KindAddDevice
	case *cloudv1.ChainLinkPayload_RemoveDevice:
		return KindRemoveDevice
	case *cloudv1.ChainLinkPayload_RotateEpoch:
		return KindRotateEpoch
	case *cloudv1.ChainLinkPayload_RenameDevice:
		return KindRenameDevice
	}
	return 0
}
