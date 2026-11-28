package chain_test

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain/chaintest"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/sig"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

var update = flag.Bool("update", false, "rewrite spec/vectors/v1/chain_links.json")

var vectorPath = filepath.Join("..", "..", "..", "spec", "vectors", "v1", "chain_links.json")

// The vector file format is documented in spec/vectors/README.md.
type vectorFile struct {
	Comment   string            `json:"comment"`
	Contexts  map[string]string `json:"contexts"`
	AccountID string            `json:"account_id"`
	AIKSeed   string            `json:"aik_seed"`
	AIKPublic string            `json:"aik_public"`
	Devices   []vectorDevice    `json:"devices"`
	Valid     []vectorLink      `json:"valid"`
	Invalid   []vectorLink      `json:"invalid"`
}

type vectorDevice struct {
	Label      string `json:"label"`
	DeviceID   string `json:"device_id"`
	DSKSeed    string `json:"dsk_seed"`
	DSKPublic  string `json:"dsk_public"`
	DXKPrivate string `json:"dxk_private"`
	DXKPublic  string `json:"dxk_public"`
}

type vectorLink struct {
	Name          string `json:"name"`
	AfterSeq      *int64 `json:"after_seq,omitempty"` // invalid: applied to the chain after valid link at this seq; -1 means as a genesis
	Kind          string `json:"kind,omitempty"`
	Seq           uint64 `json:"seq"`
	SignedPayload string `json:"signed_payload"`
	Signature     string `json:"signature"`
	LinkHash      string `json:"link_hash,omitempty"`
	Error         string `json:"error,omitempty"`
	ServerOnly    bool   `json:"server_only,omitempty"` // a rule only the server can check
}

func hx(b []byte) string { return hex.EncodeToString(b) }

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func i64(v int64) *int64 { return &v }

func appendRaw(payload []byte, extra ...[]byte) []byte {
	out := append([]byte(nil), payload...)
	for _, e := range extra {
		out = append(out, e...)
	}
	return out
}

func varintField(n protowire.Number, v uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(nil, n, protowire.VarintType), v)
}

func generate() *vectorFile {
	a := chaintest.NewDevice("phone")
	b := chaintest.NewDevice("laptop")
	c := chaintest.NewDevice("tablet")
	acct, genesis := chaintest.NewAccount("vectors", a)

	vf := &vectorFile{
		Comment: "Device chain link vectors for protocol v1. See spec/v1/chain.md and spec/vectors/README.md.",
		Contexts: map[string]string{
			"chain_link":     sig.ContextChainLink,
			"device_binding": sig.ContextDeviceBinding,
			"link_hash":      "koda-cloud/v1/chain-link-hash",
		},
		AccountID: hx(acct.ID[:]),
		AIKSeed:   hx(acct.AIK.Seed()),
		AIKPublic: hx(acct.AIKPublic()),
	}
	for _, d := range []*chaintest.Device{a, b, c} {
		vf.Devices = append(vf.Devices, vectorDevice{
			Label: d.Label, DeviceID: hx(d.ID[:]), DSKSeed: hx(d.DSK.Seed()), DSKPublic: hx(d.DSKPublic()),
			DXKPrivate: hx(d.DXK.Bytes()), DXKPublic: hx(d.DXK.PublicKey().Bytes()),
		})
	}
	valid := func(name, kind string, l *cloudv1.ChainLink, seq uint64) {
		h := chain.LinkHash(l.SignedPayload)
		vf.Valid = append(vf.Valid, vectorLink{Name: name, Kind: kind, Seq: seq,
			SignedPayload: hx(l.SignedPayload), Signature: hx(l.Signature), LinkHash: hx(h[:])})
	}
	invalid := func(name string, after int64, l *cloudv1.ChainLink, code apierr.Code, serverOnly bool) {
		vf.Invalid = append(vf.Invalid, vectorLink{Name: name, AfterSeq: i64(after),
			SignedPayload: hx(l.SignedPayload), Signature: hx(l.Signature), Error: string(code), ServerOnly: serverOnly})
	}
	other := chaintest.Ed25519Key("aik/someone-else")

	// --- Invalid genesis links.
	{
		p := genesisPayload(acct, a)
		p.ProtocolVersion = 2
		invalid("genesis_wrong_version", -1, chaintest.SignLink(acct.AIK, chaintest.Marshal(p)), apierr.Malformed, false)
		p = genesisPayload(acct, a)
		p.Seq = 1
		invalid("genesis_nonzero_seq", -1, chaintest.SignLink(acct.AIK, chaintest.Marshal(p)), apierr.Malformed, false)
		p = genesisPayload(acct, a)
		p.PrevHash = make([]byte, 32)
		invalid("genesis_with_prev_hash", -1, chaintest.SignLink(acct.AIK, chaintest.Marshal(p)), apierr.Malformed, false)
		invalid("genesis_signed_by_other_key", -1, chaintest.SignLink(other, genesis.SignedPayload), apierr.BadSignature, false)
		p = genesisPayload(acct, a)
		p.GetGenesis().Device = chaintest.Entry(chaintest.ID("account/elsewhere"), acct.AIKPublic(), a, nil)
		invalid("genesis_binding_for_other_account", -1, chaintest.SignLink(acct.AIK, chaintest.Marshal(p)), apierr.BadSignature, false)
		smallOrder := append([]byte{1}, make([]byte, 31)...)
		p = genesisPayload(acct, a)
		p.GetGenesis().AikPublic = smallOrder
		invalid("genesis_small_order_aik", -1, chaintest.SignLink(acct.AIK, chaintest.Marshal(p)), apierr.Malformed, false)
	}

	// --- The valid chain, with invalid links tried at each point.
	valid("genesis", "genesis", genesis, 0)

	// After seq 0 (one device).
	{
		p := acct.Next()
		p.Body = &cloudv1.ChainLinkPayload_RemoveDevice{RemoveDevice: &cloudv1.RemoveDevice{DeviceId: a.ID.Bytes(), NewEpoch: 1}}
		invalid("remove_last_device", 0, acct.Sign(p), apierr.ChainConflict, false)
		p = acct.Next()
		p.Body = &cloudv1.ChainLinkPayload_Genesis{Genesis: genesisPayload(acct, a).GetGenesis()}
		invalid("second_genesis", 0, acct.Sign(p), apierr.ChainConflict, false)
		p = addPayload(acct, b)
		invalid("add_signed_by_other_key", 0, chaintest.SignLink(other, chaintest.Marshal(p)), apierr.BadSignature, false)
		p = addPayload(acct, b)
		p.Seq = 2
		invalid("seq_gap", 0, acct.Sign(p), apierr.ChainConflict, false)
		p = addPayload(acct, b)
		p.PrevHash = make([]byte, 32)
		invalid("wrong_prev_hash", 0, acct.Sign(p), apierr.ChainConflict, false)
		p = addPayload(acct, b)
		p.PrevHash = nil
		invalid("missing_prev_hash", 0, acct.Sign(p), apierr.ChainConflict, false)
		p = addPayload(acct, b)
		p.AccountId = chaintest.ID("account/elsewhere").Bytes()
		invalid("other_account_id", 0, acct.Sign(p), apierr.ChainConflict, false)
		p = addPayload(acct, b)
		p.ProtocolVersion = 2
		invalid("wrong_version", 0, acct.Sign(p), apierr.Malformed, false)
		p = addPayload(acct, a)
		invalid("add_device_id_in_use", 0, acct.Sign(p), apierr.ChainConflict, true)
		sharesDXK := *b
		sharesDXK.DXK = a.DXK
		p = addPayload(acct, &sharesDXK)
		invalid("add_dxk_in_use", 0, acct.Sign(p), apierr.ChainConflict, true)

		raw := chaintest.Marshal(addPayload(acct, b))
		invalid("duplicate_seq_field", 0, chaintest.SignLink(acct.AIK, appendRaw(raw, varintField(3, 1))), apierr.Malformed, false)
		rot := protowire.AppendBytes(protowire.AppendTag(nil, 13, protowire.BytesType), varintField(1, 1))
		invalid("two_body_arms", 0, chaintest.SignLink(acct.AIK, appendRaw(raw, rot)), apierr.Malformed, false)
		invalid("unknown_field", 0, chaintest.SignLink(acct.AIK, appendRaw(raw, varintField(99, 1))), apierr.Malformed, false)

		p = addPayload(acct, b)
		p.Seq = 0
		overlong := chaintest.Marshal(p)
		overlong = append(overlong, protowire.AppendTag(nil, 3, protowire.VarintType)...)
		overlong = append(overlong, 0x81, 0x00) // seq = 1 in two bytes
		invalid("overlong_varint", 0, chaintest.SignLink(acct.AIK, overlong), apierr.Malformed, false)

		p = addPayload(acct, b)
		p.GetAddDevice().Device = chaintest.Entry(acct.ID, acct.AIKPublic(), b, nil)
		p.GetAddDevice().Device.DeviceSignature = sig.Sign(c.DSK, sig.ContextDeviceBinding,
			chain.BindingMessage(acct.ID, acct.AIKPublic(), p.GetAddDevice().Device.DeviceKeys))
		invalid("binding_signed_by_other_device", 0, acct.Sign(p), apierr.BadSignature, false)

		p = addPayload(acct, b)
		keys := chaintest.Marshal(&cloudv1.DeviceKeys{
			DeviceId: b.ID.Bytes(), DskPublic: b.DSKPublic(), DxkPublic: make([]byte, 32),
		})
		p.GetAddDevice().Device = &cloudv1.DeviceEntry{DeviceKeys: keys,
			DeviceSignature: sig.Sign(b.DSK, sig.ContextDeviceBinding, chain.BindingMessage(acct.ID, acct.AIKPublic(), keys))}
		invalid("low_order_dxk", 0, acct.Sign(p), apierr.Malformed, false)

		p = addPayload(acct, b)
		keys = chaintest.Marshal(&cloudv1.DeviceKeys{
			DeviceId: b.ID.Bytes(), DskPublic: b.DSKPublic(), DxkPublic: b.DXK.PublicKey().Bytes(),
		})
		keys = appendRaw(keys, varintField(1, 7)) // device_id twice, wrong type too
		p.GetAddDevice().Device = &cloudv1.DeviceEntry{DeviceKeys: keys,
			DeviceSignature: sig.Sign(b.DSK, sig.ContextDeviceBinding, chain.BindingMessage(acct.ID, acct.AIKPublic(), keys))}
		invalid("nested_device_keys_not_strict", 0, acct.Sign(p), apierr.Malformed, false)
	}

	l := acct.Add(b)
	valid("add_laptop", "add_device", l, 1)
	l = acct.Rename(b, []byte("new sealed label"))
	valid("rename_laptop", "rename_device", l, 2)

	// A retry of an old seq with different content.
	{
		p := acct.Next()
		p.Seq = 1
		p.Body = &cloudv1.ChainLinkPayload_RotateEpoch{RotateEpoch: &cloudv1.RotateEpoch{Epoch: 1}}
		invalid("rewrite_old_seq", 2, acct.Sign(p), apierr.ChainConflict, false)
		p = acct.Next()
		p.Body = &cloudv1.ChainLinkPayload_RotateEpoch{RotateEpoch: &cloudv1.RotateEpoch{Epoch: 2}}
		invalid("rotate_skips_epoch", 2, acct.Sign(p), apierr.ChainConflict, false)
		p = acct.Next()
		p.Body = &cloudv1.ChainLinkPayload_RemoveDevice{RemoveDevice: &cloudv1.RemoveDevice{DeviceId: c.ID.Bytes(), NewEpoch: 1}}
		invalid("remove_unknown_device", 2, acct.Sign(p), apierr.ChainConflict, false)
		p = acct.Next()
		p.Body = &cloudv1.ChainLinkPayload_RemoveDevice{RemoveDevice: &cloudv1.RemoveDevice{DeviceId: b.ID.Bytes(), NewEpoch: 0}}
		invalid("remove_without_new_epoch", 2, acct.Sign(p), apierr.ChainConflict, false)
	}

	l = acct.Add(c)
	valid("add_tablet", "add_device", l, 3)
	l = acct.Remove(c)
	valid("remove_tablet", "remove_device", l, 4)

	{
		p := acct.Next()
		p.Body = &cloudv1.ChainLinkPayload_RenameDevice{RenameDevice: &cloudv1.RenameDevice{DeviceId: c.ID.Bytes(), SealedLabel: []byte("x")}}
		invalid("rename_removed_device", 4, acct.Sign(p), apierr.ChainConflict, false)
		p = addPayload(acct, c)
		invalid("re_add_removed_device", 4, acct.Sign(p), apierr.ChainConflict, false)
	}

	l = acct.Rotate()
	valid("rotate_epoch", "rotate_epoch", l, 5)
	return vf
}

func genesisPayload(acct *chaintest.Account, d *chaintest.Device) *cloudv1.ChainLinkPayload {
	return &cloudv1.ChainLinkPayload{
		ProtocolVersion: chain.ProtocolVersion,
		AccountId:       acct.ID.Bytes(),
		CreatedMs:       chaintest.BaseTimeMs,
		Body: &cloudv1.ChainLinkPayload_Genesis{Genesis: &cloudv1.Genesis{
			AikPublic: acct.AIKPublic(),
			Device:    chaintest.Entry(acct.ID, acct.AIKPublic(), d, []byte("sealed label "+d.Label)),
		}},
	}
}

func addPayload(acct *chaintest.Account, d *chaintest.Device) *cloudv1.ChainLinkPayload {
	p := acct.Next()
	p.Body = &cloudv1.ChainLinkPayload_AddDevice{AddDevice: &cloudv1.AddDevice{
		Device: chaintest.Entry(acct.ID, acct.AIKPublic(), d, []byte("sealed label "+d.Label)),
	}}
	return p
}

func TestVectors(t *testing.T) {
	want := generate()
	if *update {
		b, err := json.MarshalIndent(want, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(vectorPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorPath, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(vectorPath)
	if err != nil {
		t.Fatalf("read vectors (run with -update to create): %v", err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	// The file must be what the generator produces: generation is
	// deterministic, so a difference means one of them was edited by hand.
	again, _ := json.MarshalIndent(want, "", "  ")
	if string(append(again, '\n')) != string(raw) {
		t.Fatal("spec/vectors/v1/chain_links.json is out of date; run go test ./internal/chain -run TestVectors -update")
	}

	accountID, err := ids.FromBytes(unhex(t, vf.AccountID))
	if err != nil {
		t.Fatal(err)
	}
	aik := ed25519.NewKeyFromSeed(unhex(t, vf.AIKSeed))
	if hx(aik.Public().(ed25519.PublicKey)) != vf.AIKPublic {
		t.Fatal("aik seed does not match public key")
	}

	// Replay the valid chain, keeping the state after each link.
	led := newMemLedger(accountID)
	var heads []chain.Head
	var ledgers []*memLedger
	var head chain.Head
	for i, v := range vf.Valid {
		l := &cloudv1.ChainLink{SignedPayload: unhex(t, v.SignedPayload), Signature: unhex(t, v.Signature)}
		var got *chain.Link
		if i == 0 {
			got, err = chain.VerifyGenesis(accountID, l)
			if err != nil {
				t.Fatalf("%s: %v", v.Name, err)
			}
			head = chain.Head{AccountID: accountID, AIK: got.AIK}
		} else {
			res, err := chain.VerifyAppend(context.Background(), head, l, 10, led)
			if err != nil {
				t.Fatalf("%s: %v", v.Name, err)
			}
			got = res.Link
		}
		if hx(got.Hash[:]) != v.LinkHash || got.Seq != v.Seq || got.Kind.String() != v.Kind {
			t.Fatalf("%s: got seq %d kind %s hash %x", v.Name, got.Seq, got.Kind, got.Hash)
		}
		led.apply(got)
		head = applyHead(head, got)
		heads = append(heads, head)
		ledgers = append(ledgers, led.clone())
	}

	for _, v := range vf.Invalid {
		l := &cloudv1.ChainLink{SignedPayload: unhex(t, v.SignedPayload), Signature: unhex(t, v.Signature)}
		var err error
		if *v.AfterSeq < 0 {
			_, err = chain.VerifyGenesis(accountID, l)
		} else {
			_, err = chain.VerifyAppend(context.Background(), heads[*v.AfterSeq], l, 10, ledgers[*v.AfterSeq])
		}
		if err == nil {
			t.Errorf("%s: accepted", v.Name)
			continue
		}
		if got := apierr.CodeOf(err); string(got) != v.Error {
			t.Errorf("%s: got %s (%v), want %s", v.Name, got, err, v.Error)
		}
	}
}

func applyHead(h chain.Head, l *chain.Link) chain.Head {
	h.Seq = l.Seq
	h.Hash = l.Hash
	if l.NewEpoch != 0 {
		h.Epoch = l.NewEpoch
	}
	return h
}
