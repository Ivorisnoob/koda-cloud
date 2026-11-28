// Package gen generates the client-side protocol vectors in spec/vectors/
// that the server must not produce itself: the server never seals, opens,
// encrypts or decrypts data (CLAUDE.md, invariant 1), so the pairing vectors
// (HPKE) and the op and snapshot vectors (XChaCha20-Poly1305) are made here,
// in a module of their own that the server does not import.
//
// It uses the standard library and golang.org/x/crypto, for
// XChaCha20-Poly1305, which the standard library does not export. Protobuf
// messages are written by hand in field order, exactly as the generated
// encoders of every language write them; receivers hash and check the bytes
// as received, so the encoder only has to be consistent, and the server's
// own tests decode these bytes with the real schema
// (server/internal/chain, TestPairingVectorChain; server/internal/syncstore,
// TestDataVectorsSchema).
//
// Run from this directory:
//
//	go test ./...            # check spec/vectors/v1/pairing.json and data.json
//	go test ./... -update    # rewrite them
package gen
