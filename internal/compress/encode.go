package compress

import (
	"encoding/binary"
	"fmt"
	"sync"
)

const (
	LevelSuperFast     = -1
	LevelUncompressed  = 0
	LevelFastest       = 1
	LevelBalanced      = 2
	LevelSmallest      = 3
	LevelSuperFastSIMD = 4
	LevelFastestSIMD   = 5
	LevelBalancedSIMD  = 6
	LevelSmallestSIMD  = 7
	LevelUltra         = 8
	LevelUltraSIMD     = 9
	LevelSIMDDelta     = 256

	copyLitBits    = 2
	maxCopy1Offset = 1024
	minCopy2Offset = 64
	maxCopy2Offset = minCopy2Offset + 65535
	copy2LitMaxLen = 7 + 4
	maxCopy2Lits   = 1 << copyLitBits
	minCopy2Length = 64
	maxCopy3Lits   = 1<<copyLitBits - 1
	minCopy3Offset = 65536
	maxCopy3Offset = 2<<20 + 65535
	minCopy3Length = 64
)

func Encode(dst, src []byte, level int) ([]byte, error) {
	if n := MaxEncodedLen(len(src)); n < 0 {
		return nil, ErrTooLarge
	} else if cap(dst) < n {
		dst = make([]byte, n)
	} else {
		dst = dst[:n]
	}
	if len(src) < minNonLiteralBlockSize {
		return encodeUncompressed(dst[:0], src), nil
	}
	dst[0] = 0
	d := 1
	d += binary.PutUvarint(dst[d:], uint64(len(src)))
	var n int
	switch level {
	case LevelUncompressed:
		return encodeUncompressed(dst[:0], src), nil
	case LevelFastest:
		n = encodeBlock(dst[d:], src)
	default:
		return nil, ErrInvalidLevel
	}
	if n > 0 {
		d += n
		return dst[:d], nil
	}
	return encodeUncompressed(dst[:0], src), nil
}

func AppendEncoded(dst, src []byte, level int) ([]byte, error) {
	wantDst := MaxEncodedLen(len(src))
	if wantDst < 0 {
		return nil, ErrTooLarge
	}
	d := len(dst)
	if cap(dst) < wantDst+d {
		dst = append(dst, make([]byte, wantDst)...)
	}
	dst = dst[:d+wantDst]
	res, err := Encode(dst[d:], src, level)
	if err != nil {
		return nil, err
	}
	if len(res) > wantDst {
		panic("overflow")
	}
	return dst[:d+len(res)], nil
}

func TryEncode(dst, src []byte, level int) []byte {
	if n := MaxEncodedLen(len(src)); n < 0 {
		return nil
	} else if cap(dst) < n {
		dst = make([]byte, n)
	} else {
		dst = dst[:n]
	}
	if len(src) < minNonLiteralBlockSize {
		return nil
	}
	dst[0] = 0
	d := 1
	d += binary.PutUvarint(dst[d:], uint64(len(src)))
	var n int
	switch level {
	case LevelFastest:
		n = encodeBlock(dst[d:], src)
	default:
		return nil
	}
	if n > 0 && d+n < len(src) {
		return dst[:d+n]
	}
	return nil
}

const inputMargin = 8
const minNonLiteralBlockSize = 16

var (
	u32Tables15 tablePool[[1 << 15]uint32]
	u16Tables13 tablePool[[1 << 13]uint16]
	u16Tables14 tablePool[[1 << 14]uint16]
)

type tablePool[T any] struct{ pool sync.Pool }

func (p *tablePool[T]) get() *T {
	if t, ok := p.pool.Get().(*T); ok {
		var zero T
		*t = zero
		return t
	}
	return new(T)
}

func (p *tablePool[T]) Put(t *T) { p.pool.Put(t) }

func encodeBlock(dst, src []byte) int {
	if len(src) < minNonLiteralBlockSize {
		return 0
	}
	if len(src) <= 64<<10 {
		return encodeBlockGo64K(dst, src)
	}
	return encodeBlockGo(dst, src)
}

func encodeUncompressed(dst, src []byte) []byte {
	if len(src) == 0 {
		return append(dst, 0)
	}
	return append(append(dst, 0, 0), src...)
}

func MaxEncodedLen(srcLen int) int {
	n := uint64(srcLen)
	if n > MaxBlockSize {
		return -1
	}
	if srcLen == 0 {
		return 1
	}
	return int(n + 2)
}

func encodeCopy2(dst []byte, offset, length int) int {
	length -= 4
	offset -= minCopy2Offset
	if debugEncode {
		if length < 0 {
			panic(fmt.Sprintf("invalid length %d", length))
		}
		if offset < 0 {
			panic(fmt.Sprintf("invalid offset %d", offset))
		}
	}
	store16(dst, 1, uint16(offset))
	if length <= 60 {
		store8(dst, 0, uint8(length)<<2|tagCopy2)
		return 3
	}
	length -= 60
	if length < 256 {
		store8(dst, 3, uint8(length))
		store8(dst, 0, 61<<2|tagCopy2)
		return 4
	}
	if length < 65536 {
		dst[4] = uint8(length >> 8)
		dst[3] = uint8(length)
		dst[0] = 62<<2 | tagCopy2
		return 5
	}
	dst[5] = uint8(length >> 16)
	dst[4] = uint8(length >> 8)
	dst[3] = uint8(length)
	dst[0] = 63<<2 | tagCopy2
	return 6
}

func emitLiteralSizeN(n int) int {
	if n == 0 {
		return 0
	}
	switch {
	case n <= 29:
		return 1
	case n <= 29+(1<<8):
		return 2
	case n <= 29+(1<<16):
		return 3
	default:
		return 4
	}
}
