//go:build !linux

package tls

import (
	"net"
	"sync/atomic"
)

type syscallConn interface{ net.Conn }

type socketReader struct{}

func newSocketReader(net.Conn) *socketReader { return nil }

func (*socketReader) read(*atomic.Bool) ([]byte, int, error) { panic("unreachable") }
