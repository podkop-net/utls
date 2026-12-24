package tls

import (
	"bytes"
	"io"
	"net"
	"sync"
)

// The buffer the records are read into (podkop-net).
//
// crypto/tls keeps rawInput for the life of a connection, as large as the records have made it,
// also while nothing is in it: a connection that waits needs none. Here the buffer comes from a
// pool for the moment of a read: when the socket has nothing and no part of a record is held,
// the read gives it back and the goroutine waits without one.
//
// There are two sizes. A read takes what the socket holds up to the size, so a caller that can
// use several records at once asks for the large one with SetReadAhead. Both hold a whole record
// beside a partial one in the way bytes.Buffer needs (twice the largest read of
// readRecordOrCCS), so the storage never grows and goes back to the pool it came from.
//
// It needs the socket: below a connection that is none, or on another system, the buffer is that
// of crypto/tls, whatever SetReadAhead says.
const (
	readBufferSize      = 40 << 10
	readAheadBufferSize = 128 << 10
)

var (
	readBufferPool      = sync.Pool{New: func() any { return new([readBufferSize]byte) }}
	readAheadBufferPool = sync.Pool{New: func() any { return new([readAheadBufferSize]byte) }}
)

func getReadBuffer(readAhead bool) []byte {
	if readAhead {
		return readAheadBufferPool.Get().(*[readAheadBufferSize]byte)[:]
	}
	return readBufferPool.Get().(*[readBufferSize]byte)[:]
}

// putReadBuffer takes the storage of a buffer of getReadBuffer; other storage is left to the
// collector.
func putReadBuffer(storage []byte) {
	switch cap(storage) {
	case readBufferSize:
		readBufferPool.Put((*[readBufferSize]byte)(storage[:readBufferSize]))
	case readAheadBufferSize:
		readAheadBufferPool.Put((*[readAheadBufferSize]byte)(storage[:readAheadBufferSize]))
	}
}

// SetReadAhead makes the next reads take up to 128 KiB from the socket instead of 40 KiB. It is
// for a connection that carries much data and whose reader takes all records that are there.
func (c *Conn) SetReadAhead(enabled bool) {
	c.readAhead.Store(enabled)
}

// readFromEmpty reads into an empty c.rawInput. It returns handled = false when it cannot find
// the socket.
func (c *Conn) readFromEmpty() (handled bool, err error) {
	if !c.socketReaderLoaded {
		c.socketReaderLoaded = true
		c.socketReader = newSocketReader(c.conn)
	}
	if c.socketReader == nil {
		return false, nil
	}
	// The data that was in the storage is out: c.input is empty here. After Reset the slice of
	// Bytes is empty and has the capacity of the whole storage.
	c.rawInput.Reset()
	putReadBuffer(c.rawInput.Bytes())
	c.rawInput = bytes.Buffer{}
	if c.hand.Len() == 0 {
		c.hand = bytes.Buffer{}
	}
	buffer, n, err := c.socketReader.read(&c.readAhead)
	if n > 0 {
		c.rawInput = *bytes.NewBuffer(buffer[:n])
		return true, nil
	}
	if buffer != nil {
		putReadBuffer(buffer)
	}
	if err == nil {
		err = io.ErrUnexpectedEOF // as atLeastReader has it
	}
	return true, err
}

// readerUpstream is a wrapper that lets its reads go to the connection below unchanged (the
// interfaces of sing).
type readerUpstream interface {
	ReaderReplaceable() bool
	Upstream() any
}

// socketBelow returns the connection that has the descriptor, below the wrappers that only look
// on.
func socketBelow(conn net.Conn) (socket net.Conn) {
	for conn != nil {
		if _, isSocket := conn.(syscallConn); isSocket {
			return conn
		}
		wrapper, isWrapper := conn.(readerUpstream)
		if !isWrapper || !wrapper.ReaderReplaceable() {
			return nil
		}
		conn, _ = wrapper.Upstream().(net.Conn)
	}
	return nil
}
