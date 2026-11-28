package gen

import "encoding/binary"

// msg builds a protobuf message field by field. Fields must be added in
// ascending number, and zero values are left out, as proto3 encoders do.
type msg []byte

func (m msg) bytes(field int, v []byte) msg {
	if len(v) == 0 {
		return m
	}
	m = binary.AppendUvarint(m, uint64(field)<<3|2)
	m = binary.AppendUvarint(m, uint64(len(v)))
	return append(m, v...)
}

func (m msg) uint(field int, v uint64) msg {
	if v == 0 {
		return m
	}
	m = binary.AppendUvarint(m, uint64(field)<<3)
	return binary.AppendUvarint(m, v)
}
