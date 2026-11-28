package chain_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/chain"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

// The pairing vectors are generated outside the server (spec/gen), because
// they need HPKE and the server never seals or opens data. This test checks
// the parts the server understands: the chain they contain passes the
// server's own verifier, and every pairing message is a well-formed instance
// of the schema the server was generated from.
var pairingVectorPath = filepath.Join("..", "..", "..", "spec", "vectors", "v1", "pairing.json")

type pairingVectorFile struct {
	AccountID string `json:"account_id"`
	Chain     []struct {
		Seq           uint64 `json:"seq"`
		SignedPayload string `json:"signed_payload"`
		Signature     string `json:"signature"`
		LinkHash      string `json:"link_hash"`
	} `json:"chain"`
	NewDevice struct {
		DeviceID  string `json:"device_id"`
		DSKPublic string `json:"dsk_public"`
		DXKPublic string `json:"dxk_public"`
	} `json:"new_device"`
	DeviceOffer string `json:"device_offer"`
	Statement   string `json:"account_statement"`
	DeviceEntry string `json:"device_entry"`
	Secrets     string `json:"account_secrets"`
	Flows       []struct {
		Name  string `json:"name"`
		Steps []struct {
			Step string `json:"step"`
			Body string `json:"body"`
		} `json:"steps"`
	} `json:"flows"`
}

func TestPairingVectorChain(t *testing.T) {
	raw, err := os.ReadFile(pairingVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var vf pairingVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	accountID, err := ids.FromBytes(unhex(t, vf.AccountID))
	if err != nil {
		t.Fatal(err)
	}
	if len(vf.Chain) != 2 {
		t.Fatalf("%d links", len(vf.Chain))
	}

	// The chain: E's genesis, then the link adding N.
	led := newMemLedger(accountID)
	var head chain.Head
	var added *chain.Link
	for i, v := range vf.Chain {
		l := &cloudv1.ChainLink{SignedPayload: unhex(t, v.SignedPayload), Signature: unhex(t, v.Signature)}
		var got *chain.Link
		if i == 0 {
			got, err = chain.VerifyGenesis(accountID, l)
			if err != nil {
				t.Fatalf("genesis: %v", err)
			}
			head = chain.Head{AccountID: accountID, AIK: got.AIK}
		} else {
			res, err := chain.VerifyAppend(context.Background(), head, l, 10, led)
			if err != nil {
				t.Fatalf("add: %v", err)
			}
			got = res.Link
			added = got
		}
		if hex.EncodeToString(got.Hash[:]) != v.LinkHash || got.Seq != v.Seq {
			t.Fatalf("link %d: seq %d hash %x", i, got.Seq, got.Hash)
		}
		led.apply(got)
		head = applyHead(head, got)
	}
	if added.Kind != chain.KindAddDevice || hex.EncodeToString(added.Device.ID[:]) != vf.NewDevice.DeviceID ||
		hex.EncodeToString(added.Device.DSK) != vf.NewDevice.DSKPublic || hex.EncodeToString(added.Device.DXK) != vf.NewDevice.DXKPublic {
		t.Fatalf("the added device is not the new device")
	}

	// Every message decodes under the schema and encodes back to the same
	// bytes, so the generator's encoding is the schema's.
	same := func(name string, b []byte, m proto.Message) {
		t.Helper()
		if err := proto.Unmarshal(b, m); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(m.ProtoReflect().GetUnknown()) != 0 {
			t.Fatalf("%s: unknown fields", name)
		}
		again, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
		if err != nil || !bytes.Equal(again, b) {
			t.Fatalf("%s: does not round-trip", name)
		}
	}
	same("device_offer", unhex(t, vf.DeviceOffer), &cloudv1.DeviceOffer{})
	same("account_statement", unhex(t, vf.Statement), &cloudv1.AccountStatement{})
	same("device_entry", unhex(t, vf.DeviceEntry), &cloudv1.DeviceEntry{})
	same("account_secrets", unhex(t, vf.Secrets), &cloudv1.AccountSecrets{})
	for _, f := range vf.Flows {
		for i, s := range f.Steps {
			var st cloudv1.PairingStep
			same(f.Name+"/"+s.Step, unhex(t, s.Body), &st)
			od := st.ProtoReflect().Descriptor().Oneofs().ByName("step")
			fd := st.ProtoReflect().WhichOneof(od)
			if fd == nil || string(fd.Name()) != s.Step {
				t.Fatalf("%s step %d: arm %v, want %s", f.Name, i, fd, s.Step)
			}
		}
	}
}
