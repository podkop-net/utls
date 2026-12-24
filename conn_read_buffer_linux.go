package tls

import (
	"net"
	"os"
	"sync/atomic"
	"syscall"
)

type syscallConn = syscall.Conn

// socketReader reads the socket with the calls of a plain Read (a try, the wait of the runtime,
// one more read), and takes the buffer for the try only.
type socketReader struct {
	conn      net.Conn
	rawConn   syscall.RawConn
	readAhead *atomic.Bool
	buffer    []byte
	n         int
	err       error
	tryRead   func(fd uintptr) bool // of the connection, so that a read allocates nothing
}

func newSocketReader(conn net.Conn) *socketReader {
	socket := socketBelow(conn)
	if socket == nil {
		return nil
	}
	rawConn, err := socket.(syscall.Conn).SyscallConn()
	if err != nil {
		return nil
	}
	r := &socketReader{conn: socket, rawConn: rawConn}
	r.tryRead = r.try
	return r
}

func (r *socketReader) try(fd uintptr) bool {
	r.buffer = getReadBuffer(r.readAhead.Load())
	for {
		r.n, r.err = syscall.Read(int(fd), r.buffer)
		if r.err != syscall.EINTR {
			break
		}
	}
	if r.err == syscall.EAGAIN {
		putReadBuffer(r.buffer)
		r.buffer, r.n, r.err = nil, 0, nil
		return false
	}
	return true
}

func (r *socketReader) read(readAhead *atomic.Bool) (buffer []byte, n int, err error) {
	r.readAhead = readAhead
	err = r.rawConn.Read(r.tryRead)
	buffer, n = r.buffer, r.n
	if opErr, isOpErr := err.(*net.OpError); isOpErr {
		opErr.Op = "read" // not "raw-read"
	} else if r.err != nil {
		n = 0
		err = r.netError(r.err)
	}
	r.buffer, r.n, r.err = nil, 0, nil
	return
}

// netError gives an error of the system call the form that Read of the connection gives it.
func (r *socketReader) netError(err error) error {
	opErr := &net.OpError{Op: "read", Source: r.conn.LocalAddr(), Addr: r.conn.RemoteAddr(), Err: os.NewSyscallError("read", err)}
	if opErr.Source != nil {
		opErr.Net = opErr.Source.Network()
	}
	return opErr
}
