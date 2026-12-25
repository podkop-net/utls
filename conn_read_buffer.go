package tls

import (
	"bytes"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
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
// beside a part of one, so the storage never grows and goes back to the pool it came from.
//
// A read ends in the middle of a record more often than not, and the part has to stay in front of
// what the next read brings. As long as the reads do not fill the small buffer the part stays
// where it is. When one has, the socket may hold more than fits: the next one goes to a large
// buffer, behind the room for the part, and the part follows only if something came. A connection
// that waits holds a part of a record in a small buffer, never in a large one.
//
// It needs the socket: below a connection that is none, or on another system, the buffer is that
// of crypto/tls, whatever SetReadAhead says.
const (
	readBufferSize      = 40 << 10
	readAheadBufferSize = 128 << 10

	// A connection whose reader is slow keeps its large buffer as long as records are in it. No
	// more than so many exist, 2 MiB, in use and in the pool; the other connections read with
	// the small one.
	maxReadAheadBuffers = 16
)

var (
	readBufferPool      = sync.Pool{New: func() any { return new([readBufferSize]byte) }}
	readAheadBufferPool sync.Pool
	readAheadBuffers    atomic.Int32 // how many exist
)

func getReadBuffer(readAhead bool) []byte {
	if readAhead {
		if storage := getReadAheadBuffer(); storage != nil {
			return storage
		}
	}
	return readBufferPool.Get().(*[readBufferSize]byte)[:]
}

// getReadAheadBuffer returns nil when there are enough of them.
func getReadAheadBuffer() []byte {
	if buffer, loaded := readAheadBufferPool.Get().(*[readAheadBufferSize]byte); loaded {
		return buffer[:]
	}
	if readAheadBuffers.Add(1) > maxReadAheadBuffers {
		readAheadBuffers.Add(-1)
		return nil
	}
	buffer := new([readAheadBufferSize]byte)
	// Not every buffer comes back: Vision lets go of it when it takes the socket over, and a
	// connection may be closed with records in it.
	runtime.SetFinalizer(buffer, func(*[readAheadBufferSize]byte) { readAheadBuffers.Add(-1) })
	return buffer[:]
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

// bufferStorage returns the whole storage of buffer, also the part in front of its data.
func bufferStorage(buffer *bytes.Buffer) []byte {
	whole := *buffer
	whole.Reset()
	storage := whole.Bytes()
	return storage[:cap(storage)]
}

// bufferOf returns a buffer that holds storage[start:end] and knows its whole storage.
func bufferOf(storage []byte, start, end int) bytes.Buffer {
	buffer := bytes.NewBuffer(storage[:end])
	buffer.Next(start)
	return *buffer
}

// SetReadAhead makes the next reads take up to 128 KiB from the socket instead of 40 KiB. It is
// for a connection that carries much data and whose reader takes all records that are there.
func (c *Conn) SetReadAhead(enabled bool) {
	c.readAhead.Store(enabled)
}

// readFromSocket reads into c.rawInput until it holds n bytes. It returns handled = false when it
// cannot find the socket.
func (c *Conn) readFromSocket(n int) (handled bool, err error) {
	if !c.socketReaderLoaded {
		c.socketReaderLoaded = true
		c.socketReader = newSocketReader(c)
	}
	if c.socketReader == nil {
		return false, nil
	}
	if c.hand.Len() == 0 {
		c.hand = bytes.Buffer{}
	}
	for c.rawInput.Len() < n {
		if err = c.socketReader.read(n); err != nil {
			return true, err
		}
	}
	return true, nil
}

// readTarget is the place of one read: storage[end:], behind the part of a record that is held.
type readTarget struct {
	storage    []byte
	start, end int
	taken      bool // from a pool for this read: the part is not in it yet
}

// nextRead chooses the place of a read into c.rawInput, which has to reach n bytes.
func (c *Conn) nextRead(n int, filled bool) (target readTarget) {
	part, held := c.rawInput.Bytes(), bufferStorage(&c.rawInput)
	if len(part) == 0 {
		// The data that was in the storage is out: c.input is empty here.
		c.rawInput = bytes.Buffer{}
		putReadBuffer(held)
		return readTarget{storage: getReadBuffer(c.readAhead.Load()), taken: true}
	}
	minRoom := n - len(part)
	switch cap(held) {
	case readAheadBufferSize:
		minRoom = readAheadBufferSize / 2
	case readBufferSize:
		if filled && c.readAhead.Load() {
			if storage := getReadAheadBuffer(); storage != nil {
				return readTarget{storage: storage, end: len(part), taken: true}
			}
		}
	default: // of the handshake
		return readTarget{storage: getReadBuffer(false), end: len(part), taken: true}
	}
	target = readTarget{storage: held, start: cap(held) - cap(part)}
	target.end = target.start + len(part)
	if len(held)-target.end < minRoom {
		target.start, target.end = 0, copy(held, part)
		c.rawInput = bufferOf(held, 0, target.end)
	}
	return target
}

// readDone takes over the n bytes that a read has put into target. n is 0 when there was nothing,
// or an error.
func (c *Conn) readDone(target readTarget, n int) {
	if n > 0 {
		if target.taken && target.end > 0 {
			held := bufferStorage(&c.rawInput)
			copy(target.storage, c.rawInput.Bytes())
			putReadBuffer(held)
		}
		c.rawInput = bufferOf(target.storage, target.start, target.end+n)
		return
	}
	if target.taken {
		putReadBuffer(target.storage)
	} else if len(target.storage) == readAheadBufferSize {
		storage := getReadBuffer(false)
		c.rawInput = bufferOf(storage, 0, copy(storage, c.rawInput.Bytes()))
		putReadBuffer(target.storage)
	}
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
