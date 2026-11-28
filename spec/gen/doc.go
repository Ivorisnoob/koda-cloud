// Package gen generates the client-side protocol vectors in spec/vectors/
// that the server must not produce itself: the server never seals or opens
// data (CLAUDE.md, invariant 1), so pairing vectors, which need HPKE, are
// made here, in a module of their own that the server does not import.
//
// It uses only the standard library. Protobuf messages are written by hand
// in field order, exactly as the generated encoders of every language write
// them; receivers hash and check the bytes as received, so the encoder only
// has to be consistent, and the server's own tests decode these bytes with
// the real schema (server/internal/chain, TestPairingVectorChain).
//
// Run from this directory:
//
//	go test ./...            # check spec/vectors/v1/pairing.json
//	go test ./... -update    # rewrite it
package gen
