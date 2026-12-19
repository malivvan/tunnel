//go:build !(amd64 || arm64 || ppc64le || riscv64) || nounsafe || purego || appengine

package compress

import (
	"encoding/binary"
)

func load8(b []byte, i int) byte {
	return b[i]
}

func load16(b []byte, i int) uint16 {
	return binary.LittleEndian.Uint16(b[i:])
}

func load32(b []byte, i int) uint32 {
	return binary.LittleEndian.Uint32(b[i:])
}

func load64(b []byte, i int) uint64 {
	return binary.LittleEndian.Uint64(b[i:])
}

func store8(b []byte, idx int, v uint8) {
	b[idx] = v
}

func store16(b []byte, idx int, v uint16) {
	binary.LittleEndian.PutUint16(b[idx:], v)
}

func store32(b []byte, idx int, v uint32) {
	binary.LittleEndian.PutUint32(b[idx:], v)
}
