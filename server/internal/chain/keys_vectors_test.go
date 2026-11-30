package chain_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/chain"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

// The key update vectors are generated outside the server (spec/gen): the
// server never seals or opens them. It checks what it understands: their
// chain passes its own verifier, with the removal written by a device other
// than the one removed, and every opened update the vectors list is a
// well-formed SignedKeyUpdate of the schema.
var keysVectorPath = filepath.Join("..", "..", "..", "spec", "vectors", "v1", "keys.json")

type keysVectorFile struct {
	AccountID string `json:"account_id"`
	Devices   map[string]struct {
		DeviceID string `json:"device_id"`
	} `json:"devices"`
	Chain []struct {
		Seq           uint64 `json:"seq"`
		SignedPayload string `json:"signed_payload"`
		Signature     string `json:"signature"`
		LinkHash      string `json:"link_hash"`
	} `json:"chain"`
	Updates []struct {
		Seq       uint64 `json:"seq"`
		Recipient string `json:"recipient"`
		Contents  string `json:"contents"`
		Signed    string `json:"signed_key_update"`
	} `json:"updates"`
}

func TestKeysVectorChain(t *testing.T) {
	raw, err := os.ReadFile(keysVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var vf keysVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	accountID, err := ids.FromBytes(unhex(t, vf.AccountID))
	if err != nil {
		t.Fatal(err)
	}
	newDevice, err := ids.FromBytes(unhex(t, vf.Devices["new"].DeviceID))
	if err != nil {
		t.Fatal(err)
	}
	led := newMemLedger(accountID)
	var head chain.Head
	for i, v := range vf.Chain {
		l := &cloudv1.ChainLink{SignedPayload: unhex(t, v.SignedPayload), Signature: unhex(t, v.Signature)}
		var got *chain.Link
		if i == 0 {
			got, err = chain.VerifyGenesis(accountID, l)
			if err != nil {
				t.Fatalf("genesis: %v", err)
			}
			head = chain.Head{AccountID: accountID, Hash: got.Hash, AIK: got.AIK}
		} else {
			// The new device writes the removal of the existing one.
			head.Submitter = newDevice
			res, err := chain.VerifyAppend(context.Background(), head, l, 10, led)
			if err != nil {
				t.Fatalf("link %d: %v", v.Seq, err)
			}
			got = res.Link
		}
		if got.Seq != v.Seq || string(unhex(t, v.LinkHash)) != string(got.Hash[:]) {
			t.Fatalf("link %d: seq or hash differs", v.Seq)
		}
		led.apply(got)
		head = applyHead(head, got)
	}
	if head.Epoch != 2 || head.Seq != 4 {
		t.Fatalf("head at seq %d, epoch %d", head.Seq, head.Epoch)
	}

	for _, u := range vf.Updates {
		var s cloudv1.SignedKeyUpdate
		if err := proto.Unmarshal(unhex(t, u.Signed), &s); err != nil {
			t.Fatalf("update at %d for %s: %v", u.Seq, u.Recipient, err)
		}
		var c cloudv1.KeyUpdateContents
		if err := proto.Unmarshal(s.GetContents(), &c); err != nil {
			t.Fatal(err)
		}
		if c.GetSeq() != u.Seq || len(c.GetArk()) != 32 || len(s.GetSignature()) != 64 ||
			string(c.GetDeviceId()) != string(unhex(t, vf.Devices[u.Recipient].DeviceID)) {
			t.Fatalf("update at %d for %s: %v", u.Seq, u.Recipient, &c)
		}
	}
}
