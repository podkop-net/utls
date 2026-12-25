//go:build !linux

package tls

import "net"

type syscallConn interface{ net.Conn }

type socketReader struct{}

func newSocketReader(*Conn) *socketReader { return nil }

func (*socketReader) read(int) error { panic("unreachable") }
