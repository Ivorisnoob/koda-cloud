package syncstore_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/syncstore"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

// The op and snapshot vectors are generated outside the server (spec/gen),
// because they need encryption and the server never decrypts. This test
// checks the parts the server has a stake in: their plaintext messages are
// well-formed under the schema the server was generated from, and their
// envelopes fit the server's limits.
var dataVectorPath = filepath.Join("..", "..", "..", "spec", "vectors", "v1", "data.json")

type dataVectorFile struct {
	Collection string `json:"collection"`
	Ops        []struct {
		Payload    string `json:"payload"`
		SignedOp   string `json:"signed_op"`
		Ciphertext string `json:"ciphertext"`
	} `json:"ops"`
	Snapshot struct {
		Payload        string `json:"payload"`
		SignedSnapshot string `json:"signed_snapshot"`
		Ciphertext     string `json:"ciphertext"`
	} `json:"snapshot"`
}

func TestDataVectorsSchema(t *testing.T) {
	raw, err := os.ReadFile(dataVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var vf dataVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	unhex := func(s string) []byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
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
	if !syncstore.ValidCollection(vf.Collection) || len(vf.Ops) == 0 {
		t.Fatal("bad collection or no ops")
	}
	for _, o := range vf.Ops {
		signed := &cloudv1.SignedOp{}
		same("signed_op", unhex(o.SignedOp), signed)
		if !bytes.Equal(signed.GetPayload(), unhex(o.Payload)) {
			t.Fatal("signed_op does not carry the payload")
		}
		p := &cloudv1.OpPayload{}
		same("op payload", signed.GetPayload(), p)
		if p.GetCollection() != vf.Collection {
			t.Fatal("op payload collection")
		}
		if n := len(unhex(o.Ciphertext)); n > syncstore.MaxCiphertext {
			t.Fatalf("op ciphertext %d bytes over the server's limit", n)
		}
	}
	signed := &cloudv1.SignedSnapshot{}
	same("signed_snapshot", unhex(vf.Snapshot.SignedSnapshot), signed)
	p := &cloudv1.SnapshotPayload{}
	same("snapshot payload", signed.GetPayload(), p)
	if len(p.GetHeads()) > syncstore.MaxSnapshotHeads {
		t.Fatal("too many heads")
	}
	if n := len(unhex(vf.Snapshot.Ciphertext)); n > syncstore.MaxSnapshot {
		t.Fatalf("snapshot ciphertext %d bytes over the server's limit", n)
	}
}
