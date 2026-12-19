package websocket

import (
	"bufio"
	"io"
)

func getBufioReader(r io.Reader) *bufio.Reader { return bufio.NewReader(r) }
func putBufioReader(*bufio.Reader)             {}
func getBufioWriter(w io.Writer) *bufio.Writer { return bufio.NewWriter(w) }
func putBufioWriter(*bufio.Writer)             {}
