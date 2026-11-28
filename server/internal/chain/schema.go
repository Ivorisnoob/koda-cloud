package chain

import "github.com/Ivorisnoob/koda-cloud/server/internal/strictpb"

// Sizes of the fields of a link. Exact lengths are checked after decoding;
// these maxima bound the work before it.
const (
	// MaxPayloadSize bounds a link's signed_payload.
	MaxPayloadSize = 8 * 1024
	// MaxLabelSize bounds a sealed device label.
	MaxLabelSize = 512
	// maxDeviceKeysSize bounds a serialized DeviceKeys.
	maxDeviceKeysSize = 1024
)

// The strict schemas mirror proto/koda/cloud/v1/chain.proto. A field added
// to a signed message there must be added here in the same change, or links
// using it are rejected (which is the safe direction).
var (
	deviceKeysSchema = &strictpb.Schema{Name: "DeviceKeys", Fields: []strictpb.Field{
		{Num: 1, Name: "device_id", Kind: strictpb.Bytes, MaxLen: 16},
		{Num: 2, Name: "dsk_public", Kind: strictpb.Bytes, MaxLen: 32},
		{Num: 3, Name: "dxk_public", Kind: strictpb.Bytes, MaxLen: 32},
		{Num: 4, Name: "sealed_label", Kind: strictpb.Bytes, MaxLen: MaxLabelSize},
	}}

	deviceEntrySchema = &strictpb.Schema{Name: "DeviceEntry", Fields: []strictpb.Field{
		{Num: 1, Name: "device_keys", Kind: strictpb.Bytes, MaxLen: maxDeviceKeysSize, Sub: deviceKeysSchema},
		{Num: 2, Name: "device_signature", Kind: strictpb.Bytes, MaxLen: 64},
	}}

	genesisSchema = &strictpb.Schema{Name: "Genesis", Fields: []strictpb.Field{
		{Num: 1, Name: "aik_public", Kind: strictpb.Bytes, MaxLen: 32},
		{Num: 2, Name: "device", Kind: strictpb.Message, MaxLen: 2048, Sub: deviceEntrySchema},
	}}

	addDeviceSchema = &strictpb.Schema{Name: "AddDevice", Fields: []strictpb.Field{
		{Num: 1, Name: "device", Kind: strictpb.Message, MaxLen: 2048, Sub: deviceEntrySchema},
	}}

	removeDeviceSchema = &strictpb.Schema{Name: "RemoveDevice", Fields: []strictpb.Field{
		{Num: 1, Name: "device_id", Kind: strictpb.Bytes, MaxLen: 16},
		{Num: 2, Name: "new_epoch", Kind: strictpb.Uint64},
		{Num: 3, Name: "new_aik_public", Kind: strictpb.Bytes, MaxLen: 32},
		{Num: 4, Name: "handover_signature", Kind: strictpb.Bytes, MaxLen: 64},
		{Num: 5, Name: "possession_signature", Kind: strictpb.Bytes, MaxLen: 64},
	}}

	rotateEpochSchema = &strictpb.Schema{Name: "RotateEpoch", Fields: []strictpb.Field{
		{Num: 1, Name: "epoch", Kind: strictpb.Uint64},
	}}

	renameDeviceSchema = &strictpb.Schema{Name: "RenameDevice", Fields: []strictpb.Field{
		{Num: 1, Name: "device_id", Kind: strictpb.Bytes, MaxLen: 16},
		{Num: 2, Name: "sealed_label", Kind: strictpb.Bytes, MaxLen: MaxLabelSize},
	}}

	payloadSchema = &strictpb.Schema{Name: "ChainLinkPayload", Fields: []strictpb.Field{
		{Num: 1, Name: "protocol_version", Kind: strictpb.Uint32},
		{Num: 2, Name: "account_id", Kind: strictpb.Bytes, MaxLen: 16},
		{Num: 3, Name: "seq", Kind: strictpb.Uint64},
		{Num: 4, Name: "prev_hash", Kind: strictpb.Bytes, MaxLen: 32},
		{Num: 5, Name: "created_ms", Kind: strictpb.Int64},
		{Num: 10, Name: "genesis", Kind: strictpb.Message, MaxLen: 4096, Oneof: "body", Sub: genesisSchema},
		{Num: 11, Name: "add_device", Kind: strictpb.Message, MaxLen: 4096, Oneof: "body", Sub: addDeviceSchema},
		{Num: 12, Name: "remove_device", Kind: strictpb.Message, MaxLen: 256, Oneof: "body", Sub: removeDeviceSchema},
		{Num: 13, Name: "rotate_epoch", Kind: strictpb.Message, MaxLen: 32, Oneof: "body", Sub: rotateEpochSchema},
		{Num: 14, Name: "rename_device", Kind: strictpb.Message, MaxLen: 1024, Oneof: "body", Sub: renameDeviceSchema},
	}}
)
