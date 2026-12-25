package tls

import (
	"io"
	"net"
	"os"
	"syscall"
)

type syscallConn = syscall.Conn

// socketReader reads the socket with the calls of a plain Read (a try, the wait of the runtime,
// one more read), and takes the buffer for the try only.
type socketReader struct {
	tlsConn *Conn
	conn    net.Conn
	rawConn syscall.RawConn
	n       int  // the bytes that rawInput has to reach
	filled  bool // the last read has filled its room: there may be more
	err     error
	tryRead func(fd uintptr) bool // of the connection, so that a read allocates nothing
}

func newSocketReader(c *Conn) *socketReader {
	socket := socketBelow(c.conn)
	if socket == nil {
		return nil
	}
	rawConn, err := socket.(syscall.Conn).SyscallConn()
	if err != nil {
		return nil
	}
	r := &socketReader{tlsConn: c, conn: socket, rawConn: rawConn}
	r.tryRead = r.try
	return r
}

func (r *socketReader) try(fd uintptr) bool {
	target := r.tlsConn.nextRead(r.n, r.filled)
	room := target.storage[target.end:]
	var n int
	for {
		n, r.err = syscall.Read(int(fd), room)
		if r.err != syscall.EINTR {
			break
		}
	}
	if r.err != nil {
		n = 0
	} else if n == 0 {
		r.err = io.ErrUnexpectedEOF // as atLeastReader has it
	}
	r.filled = n == len(room)
	r.tlsConn.readDone(target, n)
	if r.err == syscall.EAGAIN {
		r.err = nil
		return false
	}
	return true
}

// read reads once into rawInput of the connection, which has to reach n bytes.
func (r *socketReader) read(n int) error {
	r.n = n
	err := r.rawConn.Read(r.tryRead)
	if opErr, isOpErr := err.(*net.OpError); isOpErr {
		opErr.Op = "read" // not "raw-read"
	} else if err == nil {
		err = r.err
		if err != nil && err != io.ErrUnexpectedEOF {
			err = r.netError(err)
		}
	}
	r.err = nil
	return err
}

// netError gives an error of the system call the form that Read of the connection gives it.
func (r *socketReader) netError(err error) error {
	opErr := &net.OpError{Op: "read", Source: r.conn.LocalAddr(), Addr: r.conn.RemoteAddr(), Err: os.NewSyscallError("read", err)}
	if opErr.Source != nil {
		opErr.Net = opErr.Source.Network()
	}
	return opErr
}
