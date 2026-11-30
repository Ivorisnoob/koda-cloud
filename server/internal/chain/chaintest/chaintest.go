// Package chaintest builds device chains the way a client would, for tests
// and for generating spec/vectors. Keys are derived from fixed labels so the
// output is deterministic.
package chaintest

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/chain"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/sig"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

// BaseTimeMs is the created_ms of genesis in generated chains.
const BaseTimeMs int64 = 1764000000000

func seed(label string) []byte {
	s := sha256.Sum256([]byte("koda-cloud test key/" + label))
	return s[:]
}

// Ed25519Key derives an Ed25519 key from a label.
func Ed25519Key(label string) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(seed(label))
}

// X25519Key derives an X25519 key from a label.
func X25519Key(label string) *ecdh.PrivateKey {
	k, err := ecdh.X25519().NewPrivateKey(seed(label))
	if err != nil {
		panic(err)
	}
	return k
}

// ID derives an id from a label.
func ID(label string) ids.ID {
	var id ids.ID
	copy(id[:], seed("id/"+label))
	return id
}

// Device is a device's keys.
type Device struct {
	Label string
	ID    ids.ID
	DSK   ed25519.PrivateKey
	DXK   *ecdh.PrivateKey
}

// NewDevice derives a device from a label.
func NewDevice(label string) *Device {
	return &Device{
		Label: label,
		ID:    ID("device/" + label),
		DSK:   Ed25519Key("dsk/" + label),
		DXK:   X25519Key("dxk/" + label),
	}
}

// DSKPublic returns the device's public signing key.
func (d *Device) DSKPublic() []byte { return d.DSK.Public().(ed25519.PublicKey) }

// Account is a client-side view of an account's chain.
type Account struct {
	Label string
	ID    ids.ID
	// AIK is the key in force; Remove replaces it.
	AIK ed25519.PrivateKey
	// AIKHistory is every AIK the account has had, oldest first.
	AIKHistory []AIKRecord
	Seq        uint64
	Head       chain.Hash
	Epoch      uint64
}

// AIKRecord is an AIK and the seq of the first link it signs.
type AIKRecord struct {
	FromSeq uint64
	Key     ed25519.PrivateKey
}

// AIKPublic returns the account's public identity key.
func (a *Account) AIKPublic() []byte { return a.AIK.Public().(ed25519.PublicKey) }

// Marshal encodes a message deterministically.
func Marshal(m proto.Message) []byte {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

// SignLink signs raw payload bytes with an AIK.
func SignLink(aik ed25519.PrivateKey, payload []byte) *cloudv1.ChainLink {
	return &cloudv1.ChainLink{
		SignedPayload: payload,
		Signature:     sig.Sign(aik, sig.ContextChainLink, payload),
	}
}

// Entry builds a device entry with its proof of possession.
func Entry(accountID ids.ID, aikPublic []byte, d *Device, label []byte) *cloudv1.DeviceEntry {
	keys := Marshal(&cloudv1.DeviceKeys{
		DeviceId:    d.ID.Bytes(),
		DskPublic:   d.DSKPublic(),
		DxkPublic:   d.DXK.PublicKey().Bytes(),
		SealedLabel: label,
	})
	return &cloudv1.DeviceEntry{
		DeviceKeys:      keys,
		DeviceSignature: sig.Sign(d.DSK, sig.ContextDeviceBinding, chain.BindingMessage(accountID, aikPublic, keys)),
	}
}

// NewAccount derives an account from a label and returns it with its genesis
// link, whose first device is first.
func NewAccount(label string, first *Device) (*Account, *cloudv1.ChainLink) {
	a := &Account{Label: label, ID: ID("account/" + label), AIK: Ed25519Key("aik/" + label)}
	a.AIKHistory = []AIKRecord{{FromSeq: 0, Key: a.AIK}}
	p := &cloudv1.ChainLinkPayload{
		ProtocolVersion: chain.ProtocolVersion,
		AccountId:       a.ID.Bytes(),
		Seq:             0,
		CreatedMs:       BaseTimeMs,
		Body: &cloudv1.ChainLinkPayload_Genesis{Genesis: &cloudv1.Genesis{
			AikPublic: a.AIKPublic(),
			Device:    Entry(a.ID, a.AIKPublic(), first, []byte("sealed label "+first.Label)),
		}},
	}
	l := SignLink(a.AIK, Marshal(p))
	a.Head = chain.LinkHash(l.SignedPayload)
	return a, l
}

// Next returns the payload skeleton of the next link.
func (a *Account) Next() *cloudv1.ChainLinkPayload {
	return &cloudv1.ChainLinkPayload{
		ProtocolVersion: chain.ProtocolVersion,
		AccountId:       a.ID.Bytes(),
		Seq:             a.Seq + 1,
		PrevHash:        append([]byte(nil), a.Head[:]...),
		CreatedMs:       BaseTimeMs + int64(a.Seq+1)*1000,
	}
}

// Sign signs a payload without advancing the head.
func (a *Account) Sign(p *cloudv1.ChainLinkPayload) *cloudv1.ChainLink {
	return SignLink(a.AIK, Marshal(p))
}

// Accept advances the head past l, which must be the next link.
func (a *Account) Accept(l *cloudv1.ChainLink, newEpoch bool) {
	a.Seq++
	a.Head = chain.LinkHash(l.SignedPayload)
	if newEpoch {
		a.Epoch++
	}
}

// Add returns the link adding d, and advances the head.
func (a *Account) Add(d *Device) *cloudv1.ChainLink {
	p := a.Next()
	p.Body = &cloudv1.ChainLinkPayload_AddDevice{AddDevice: &cloudv1.AddDevice{
		Device: Entry(a.ID, a.AIKPublic(), d, []byte("sealed label "+d.Label)),
	}}
	l := a.Sign(p)
	a.Accept(l, false)
	return l
}

// NextAIK derives the AIK a removal at the next seq hands over to.
func (a *Account) NextAIK() ed25519.PrivateKey {
	return Ed25519Key(fmt.Sprintf("aik/%s/%d", a.Label, a.Seq+1))
}

// RemovePayload returns the payload of the next link, removing d and
// handing the account over to newAIK, with both hand-over signatures.
func (a *Account) RemovePayload(d *Device, newAIK ed25519.PrivateKey) *cloudv1.ChainLinkPayload {
	p := a.Next()
	newPub := newAIK.Public().(ed25519.PublicKey)
	msg := chain.HandoverMessage(a.ID, p.Seq, a.Head, a.AIKPublic(), newPub)
	p.Body = &cloudv1.ChainLinkPayload_RemoveDevice{RemoveDevice: &cloudv1.RemoveDevice{
		DeviceId:            d.ID.Bytes(),
		NewEpoch:            a.Epoch + 1,
		NewAikPublic:        newPub,
		HandoverSignature:   sig.Sign(a.AIK, sig.ContextAIKHandover, msg),
		PossessionSignature: sig.Sign(newAIK, sig.ContextAIKPossession, msg),
	}}
	return p
}

// Remove returns the link removing d, signed by the AIK in force, and
// advances the head and epoch and puts the new AIK in force.
func (a *Account) Remove(d *Device) *cloudv1.ChainLink {
	k := a.NextAIK()
	l := a.Sign(a.RemovePayload(d, k))
	a.Accept(l, true)
	a.AIK = k
	a.AIKHistory = append(a.AIKHistory[:len(a.AIKHistory):len(a.AIKHistory)], AIKRecord{FromSeq: a.Seq + 1, Key: k})
	return l
}

// Rotate returns a link moving to the next epoch, and advances.
func (a *Account) Rotate() *cloudv1.ChainLink {
	p := a.Next()
	p.Body = &cloudv1.ChainLinkPayload_RotateEpoch{RotateEpoch: &cloudv1.RotateEpoch{Epoch: a.Epoch + 1}}
	l := a.Sign(p)
	a.Accept(l, true)
	return l
}

// Rename returns a link relabelling d, and advances.
func (a *Account) Rename(d *Device, label []byte) *cloudv1.ChainLink {
	p := a.Next()
	p.Body = &cloudv1.ChainLinkPayload_RenameDevice{RenameDevice: &cloudv1.RenameDevice{
		DeviceId:    d.ID.Bytes(),
		SealedLabel: label,
	}}
	l := a.Sign(p)
	a.Accept(l, false)
	return l
}

// Bundle returns the re-sealed recovery bundle a client would send with l:
// one for a link that changes the account secrets, none otherwise.
func Bundle(l *cloudv1.ChainLink) []byte {
	var p cloudv1.ChainLinkPayload
	if err := proto.Unmarshal(l.GetSignedPayload(), &p); err != nil {
		return nil
	}
	if p.GetRemoveDevice() != nil || p.GetRotateEpoch() != nil {
		return []byte(fmt.Sprintf("bundle sealed with seq %d", p.GetSeq()))
	}
	return nil
}

// KeyUpdates returns the key updates a client would send with l, given the
// devices active before it: for a removal or rotation, one placeholder per
// device active after it (the server never opens them, spec/v1/keys.md);
// none for any other link.
func KeyUpdates(l *cloudv1.ChainLink, active []ids.ID) []*cloudv1.KeyUpdate {
	var p cloudv1.ChainLinkPayload
	if err := proto.Unmarshal(l.GetSignedPayload(), &p); err != nil {
		return nil
	}
	if p.GetRemoveDevice() == nil && p.GetRotateEpoch() == nil {
		return nil
	}
	var out []*cloudv1.KeyUpdate
	for _, id := range active {
		if rd := p.GetRemoveDevice(); rd != nil && string(rd.GetDeviceId()) == string(id[:]) {
			continue
		}
		out = append(out, &cloudv1.KeyUpdate{
			DeviceId: id.Bytes(),
			Sealed:   []byte(fmt.Sprintf("key update for seq %d, device %s", p.GetSeq(), id)),
		})
	}
	return out
}

// HeadState returns the server-side head for this account.
func (a *Account) HeadState() chain.Head {
	return chain.Head{AccountID: a.ID, Seq: a.Seq, Hash: a.Head, AIK: a.AIKPublic(), Epoch: a.Epoch}
}
