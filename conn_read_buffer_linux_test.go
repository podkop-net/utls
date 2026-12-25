package tls

import (
	"bytes"
	"errors"
	"io"
	"math/rand"
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// readBufferPair is a TLS connection over the loopback, wrap puts something between the client
// and its socket.
func readBufferPair(t *testing.T, version uint16, wrap func(net.Conn) net.Conn) (client *Conn, server *Conn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	clientConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	serverConn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clientConn.Close(); serverConn.Close() })
	config := testConfig.Clone()
	config.MinVersion, config.MaxVersion = version, version
	config.DynamicRecordSizingDisabled = true
	server = Server(serverConn, config)
	done := make(chan error, 1)
	go func() { done <- server.Handshake() }()
	if wrap != nil {
		clientConn = wrap(clientConn)
	}
	client = Client(clientConn, config)
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return client, server
}

// heldStorage is the storage the connection holds while no read runs.
func heldStorage(c *Conn) int {
	storage := c.rawInput
	storage.Reset()
	return cap(storage.Bytes())
}

// Whatever the sizes of the records and the reads, the bytes arrive as sent, and between two
// records that are far apart the connection holds no buffer.
func TestReadBufferData(t *testing.T) {
	for _, version := range []uint16{VersionTLS12, VersionTLS13} {
		for _, readAhead := range []bool{false, true} {
			client, server := readBufferPair(t, version, nil)
			client.SetReadAhead(readAhead)
			random := rand.New(rand.NewSource(1))
			data := make([]byte, 4<<20)
			random.Read(data)
			go func() {
				random := rand.New(rand.NewSource(2))
				for rest := data; len(rest) > 0; {
					n := min2(1+random.Intn(60000), len(rest))
					if random.Intn(4) == 0 {
						n = min2(n, 1+random.Intn(100))
					}
					if _, err := server.Write(rest[:n]); err != nil {
						t.Error(err)
						return
					}
					rest = rest[n:]
					if random.Intn(20) == 0 {
						time.Sleep(time.Millisecond)
					}
				}
			}()
			got := make([]byte, 0, len(data))
			buffer := make([]byte, 70000)
			for len(got) < len(data) {
				n, err := client.Read(buffer[:1+random.Intn(len(buffer))])
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, buffer[:n]...)
				if held := heldStorage(client); held != readBufferSize && held != readAheadBufferSize {
					t.Fatalf("a storage of %d bytes", held)
				}
			}
			if !bytes.Equal(got, data) {
				t.Fatal("other bytes")
			}
			// the last record is out: the next read waits, here until its deadline
			client.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			if n, err := client.Read(buffer); err == nil {
				t.Fatalf("%d bytes too many", n)
			}
			client.SetReadDeadline(time.Time{})
			if held := heldStorage(client); held != 0 {
				t.Errorf("version %x: a read that waited holds %d bytes", version, held)
			}
			if _, err := server.Write([]byte("more")); err != nil {
				t.Fatal(err)
			}
			if n, err := client.Read(buffer); err != nil || string(buffer[:n]) != "more" {
				t.Fatal(string(buffer[:n]), err)
			}
		}
	}
}

func min2(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// The large buffer is used only when it is asked for.
func TestReadBufferReadAhead(t *testing.T) {
	client, server := readBufferPair(t, VersionTLS13, nil)
	data := make([]byte, 200<<10)
	for _, test := range []struct {
		readAhead bool
		size      int
	}{{false, readBufferSize}, {true, readAheadBufferSize}, {false, readBufferSize}} {
		client.SetReadAhead(test.readAhead)
		written := make(chan error, 1)
		go func() {
			_, err := server.Write(data)
			written <- err
		}()
		time.Sleep(20 * time.Millisecond)
		if _, err := io.ReadFull(client, data[:1]); err != nil {
			t.Fatal(err)
		}
		if held := heldStorage(client); held != test.size {
			t.Errorf("read ahead %v: a storage of %d bytes", test.readAhead, held)
		}
		if _, err := io.ReadFull(client, data[1:]); err != nil {
			t.Fatal(err)
		}
		if err := <-written; err != nil {
			t.Fatal(err)
		}
	}
}

// A deadline ends the wait and nothing else: the connection goes on, also in the middle of a
// record.
func TestReadBufferDeadline(t *testing.T) {
	client, server := readBufferPair(t, VersionTLS13, nil)
	buffer := make([]byte, 100)
	expire := func() {
		t.Helper()
		client.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		_, err := client.Read(buffer)
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("the read ended with %v", err)
		}
		client.SetReadDeadline(time.Time{})
	}
	expire()
	server.out.Lock()
	record, err := server.out.encrypt([]byte{23, 3, 3, 0, 0}, append([]byte("whole"), make([]byte, 0)...), rand.New(rand.NewSource(1)))
	server.out.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	server.conn.Write(record[:9])
	expire()
	server.conn.Write(record[9:])
	if n, err := client.Read(buffer); err != nil || string(buffer[:n]) != "whole" {
		t.Fatal(string(buffer[:n]), err)
	}
}

// The ends of a connection read as they do with a plain Read.
func TestReadBufferErrors(t *testing.T) {
	for _, test := range []struct {
		name string
		end  func(client, server *Conn)
		is   error
	}{
		{"close notify", func(_, server *Conn) { server.Close() }, io.EOF},
		{"end of the stream", func(_, server *Conn) { server.conn.Close() }, io.EOF},
		{"reset", func(_, server *Conn) {
			server.conn.(*net.TCPConn).SetLinger(0)
			server.conn.Close()
		}, syscall.ECONNRESET},
		{"closed here", func(client, _ *Conn) { client.conn.Close() }, net.ErrClosed},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, waits := range []bool{true, false} {
				client, server := readBufferPair(t, VersionTLS13, nil)
				if waits {
					time.AfterFunc(20*time.Millisecond, func() { test.end(client, server) })
				} else {
					test.end(client, server)
					time.Sleep(20 * time.Millisecond)
				}
				_, err := client.Read(make([]byte, 100))
				if !errors.Is(err, test.is) {
					t.Errorf("waits %v: %v", waits, err)
				}
				if _, again := client.Read(make([]byte, 100)); again == nil {
					t.Error("the error does not stay")
				}
			}
		})
	}
}

type lookingOn struct {
	net.Conn
	replaceable bool
	reads       int
}

func (c *lookingOn) Read(p []byte) (int, error) { c.reads++; return c.Conn.Read(p) }
func (c *lookingOn) ReaderReplaceable() bool    { return c.replaceable }
func (c *lookingOn) Upstream() any              { return c.Conn }

// The socket is found below a wrapper that lets its reads go, and a wrapper that does not, or
// that says nothing, is read itself.
func TestReadBufferWrapper(t *testing.T) {
	for _, replaceable := range []bool{true, false} {
		wrapper := &lookingOn{replaceable: replaceable}
		client, server := readBufferPair(t, VersionTLS13, func(conn net.Conn) net.Conn {
			wrapper.Conn = conn
			return wrapper
		})
		wrapper.reads = 0
		go server.Write([]byte("data"))
		if _, err := io.ReadFull(client, make([]byte, 4)); err != nil {
			t.Fatal(err)
		}
		if passed := wrapper.reads == 0; passed != replaceable {
			t.Errorf("replaceable %v: %d reads through the wrapper", replaceable, wrapper.reads)
		}
	}
	client, server := readBufferPair(t, VersionTLS13, func(conn net.Conn) net.Conn { return struct{ net.Conn }{conn} })
	go server.Write([]byte("data"))
	if _, err := io.ReadFull(client, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
}

// ReadBufferedRecord takes the records that are there one by one, whatever is in them, and never
// waits: not behind a record that readRecord skips, and not for the rest of one.
func TestReadBufferedRecord(t *testing.T) {
	for _, version := range []uint16{VersionTLS12, VersionTLS13} {
		client, server := readBufferPair(t, version, nil)
		client.SetReadDeadline(time.Now().Add(20 * time.Millisecond)) // takes the session ticket of TLS 1.3
		if n, err := client.Read(make([]byte, 1)); err == nil {
			t.Fatalf("%d bytes of nothing", n)
		}
		client.SetReadDeadline(time.Time{})
		var records []byte
		record := func(typ recordType, payload []byte) {
			record, err := server.out.encrypt([]byte{byte(typ), 3, 3, byte(len(payload) >> 8), byte(len(payload))}, payload, server.config.rand())
			if err != nil {
				t.Fatal(err)
			}
			records = append(records, record...)
		}
		data := bytes.Repeat([]byte("data"), 1000)
		record(recordTypeApplicationData, data)
		record(recordTypeApplicationData, nil)
		record(recordTypeAlert, []byte{alertLevelWarning, byte(alertUserCanceled)})
		skipped := 2
		if version == VersionTLS13 { // a type, then zeros: the padding of an empty record
			record(0, append([]byte{byte(recordTypeApplicationData)}, make([]byte, 250)...))
			record(0, append([]byte{alertLevelWarning, byte(alertUserCanceled), byte(recordTypeAlert)}, make([]byte, 250)...))
			skipped = 4
		}
		record(recordTypeApplicationData, data)
		whole := len(records)
		record(recordTypeAlert, []byte{alertLevelWarning, byte(alertCloseNotify)})
		if _, err := server.conn.Write(records[:len(records)-1]); err != nil {
			t.Fatal(err)
		}
		for buffered := 0; buffered < len(records)-1; { // all in the socket before the first read
			time.Sleep(time.Millisecond)
			raw, _ := client.conn.(*net.TCPConn).SyscallConn()
			peeked := make([]byte, len(records))
			raw.Read(func(fd uintptr) bool {
				buffered, _, _ = syscall.Recvfrom(int(fd), peeked, syscall.MSG_PEEK)
				return true
			})
		}
		client.in.Lock()
		if handled, err := client.ReadBufferedRecord(); handled || err != nil {
			t.Fatalf("version %x: a record out of nothing: %v, %v", version, handled, err)
		}
		if err := client.readRecord(); err != nil {
			t.Fatal(err)
		}
		take := func() {
			got := make([]byte, len(data))
			if n, _ := client.input.Read(got); n != len(data) || client.input.Len() > 0 || !bytes.Equal(got, data) {
				t.Fatalf("version %x: other bytes", version)
			}
		}
		take()
		for i := 0; i < skipped+1; i++ {
			if handled, err := client.ReadBufferedRecord(); !handled || err != nil {
				t.Fatalf("version %x, record %d: %v, %v", version, i, handled, err)
			}
			if i < skipped && client.input.Len() > 0 {
				t.Fatalf("version %x, record %d: data", version, i)
			}
		}
		take()
		if held := client.rawInput.Len(); held != len(records)-1-whole {
			t.Fatalf("version %x: %d bytes left", version, held)
		}
		if handled, err := client.ReadBufferedRecord(); handled || err != nil {
			t.Fatalf("version %x: a record that is not whole: %v, %v", version, handled, err)
		}
		if _, err := server.conn.Write(records[len(records)-1:]); err != nil {
			t.Fatal(err)
		}
		if err := client.readRecord(); err != io.EOF {
			t.Fatalf("version %x: %v at the end", version, err)
		}
		if handled, err := client.ReadBufferedRecord(); handled || err != nil {
			t.Fatalf("version %x: %v, %v behind the end", version, handled, err)
		}
		client.in.Unlock()
	}
}

// rawRecord is one record of the server as it goes over the wire.
func rawRecord(t *testing.T, server *Conn, typ recordType, payload []byte) []byte {
	t.Helper()
	record, err := server.out.encrypt([]byte{byte(typ), 3, 3, byte(len(payload) >> 8), byte(len(payload))}, payload, server.config.rand())
	if err != nil {
		t.Fatal(err)
	}
	return record
}

// readUntilWait reads what is there. It returns when the connection has waited for more, and
// checks what it held while it did: nothing, or a small buffer with a part of a record.
func readUntilWait(t *testing.T, client *Conn) (data []byte) {
	t.Helper()
	buffer := make([]byte, 20000)
	defer client.SetReadDeadline(time.Time{})
	for wait := time.Millisecond; ; {
		client.SetReadDeadline(time.Now().Add(wait))
		n, err := client.Read(buffer)
		data = append(data, buffer[:n]...)
		if err == nil {
			continue
		}
		if netErr, isNetErr := err.(net.Error); !isNetErr || !netErr.Timeout() {
			t.Fatal(err)
		}
		held, part := heldStorage(client), client.rawInput.Len()
		if part == 0 && held == 0 || part > 0 && held == readBufferSize {
			return
		}
		// On a slow machine the time can be over before the read has tried the socket.
		if wait *= 4; wait > time.Second {
			t.Fatalf("waits with %d bytes of a record in a storage of %d", part, held)
		}
	}
}

// The records are cut at every place, and the connection waits there. A read behind the cut goes
// where the last one left the part, or to a large buffer because the last one filled its room.
func TestReadBufferCut(t *testing.T) {
	random := rand.New(rand.NewSource(3))
	for _, version := range []uint16{VersionTLS12, VersionTLS13} {
		for _, mode := range []string{"small", "large", "filled"} {
			client, server := readBufferPair(t, version, nil)
			client.SetReadAhead(mode != "small")
			readUntilWait(t, client)
			whole := 1
			for cut := 0; cut < whole; cut++ {
				var data, records []byte
				for _, size := range []int{150, 1, 90} {
					payload := make([]byte, size)
					random.Read(payload)
					data = append(data, payload...)
					records = append(records, rawRecord(t, server, recordTypeApplicationData, payload)...)
				}
				whole = len(records)
				if _, err := server.conn.Write(records[:cut]); err != nil {
					t.Fatal(err)
				}
				got := readUntilWait(t, client)
				client.socketReader.filled = mode == "filled"
				if _, err := server.conn.Write(records[cut:]); err != nil {
					t.Fatal(err)
				}
				rest := make([]byte, len(data)-len(got))
				if _, err := io.ReadFull(client, rest); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(append(got, rest...), data) {
					t.Fatalf("version %x, %s: other bytes behind a cut at %d", version, mode, cut)
				}
			}
		}
	}
}

// Behind a read that has filled the small buffer comes one with the large buffer, although a part
// of a record is held.
func TestReadBufferChangesToLarge(t *testing.T) {
	for _, version := range []uint16{VersionTLS12, VersionTLS13} {
		client, server := readBufferPair(t, version, nil)
		readUntilWait(t, client)
		data := make([]byte, 15*8192)
		rand.New(rand.NewSource(4)).Read(data)
		var records []byte
		for i := 0; i < len(data); i += 8192 {
			records = append(records, rawRecord(t, server, recordTypeApplicationData, data[i:i+8192])...)
		}
		go server.conn.Write(records)
		raw, _ := client.conn.(*net.TCPConn).SyscallConn()
		for buffered, peeked := 0, make([]byte, readBufferSize); buffered < readBufferSize; {
			time.Sleep(time.Millisecond)
			raw.Read(func(fd uintptr) bool {
				buffered, _, _ = syscall.Recvfrom(int(fd), peeked, syscall.MSG_PEEK)
				return true
			})
		}
		got := make([]byte, len(data))
		for _, step := range []struct{ start, end, storage int }{
			{0, 4*8192 - 1, readBufferSize}, {4*8192 - 1, 4 * 8192, readBufferSize}, {4 * 8192, 4*8192 + 1, readAheadBufferSize},
		} {
			if _, err := io.ReadFull(client, got[step.start:step.end]); err != nil {
				t.Fatal(err)
			}
			if held := heldStorage(client); held != step.storage {
				t.Fatalf("version %x: behind %d bytes a storage of %d", version, step.end, held)
			}
			client.SetReadAhead(true)
		}
		if _, err := io.ReadFull(client, got[4*8192+1:]); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("version %x: other bytes", version)
		}
	}
}

// Records of every size, as they come from a line that cuts them anywhere.
func TestReadBufferSizes(t *testing.T) {
	step := 1
	if testing.Short() {
		step = 61
	}
	for _, readAhead := range []bool{false, true} {
		client, server := readBufferPair(t, VersionTLS13, nil)
		client.SetReadAhead(readAhead)
		block := make([]byte, 2*maxPlaintext)
		rand.New(rand.NewSource(4)).Read(block)
		go func() {
			random := rand.New(rand.NewSource(5))
			var wire []byte
			for size := 1; size <= maxPlaintext; size += step {
				wire = append(wire, rawRecord(t, server, recordTypeApplicationData, block[size:2*size])...)
				for last := size+step > maxPlaintext; len(wire) > 200000 || last && len(wire) > 0; {
					n := min2(1+random.Intn(150000), len(wire))
					if random.Intn(3) == 0 {
						n = min2(n, 1+random.Intn(3000))
					}
					if _, err := server.conn.Write(wire[:n]); err != nil {
						return
					}
					wire = wire[n:]
				}
			}
			server.CloseWrite()
		}()
		got := make([]byte, maxPlaintext)
		for size := 1; size <= maxPlaintext; size += step {
			if _, err := io.ReadFull(client, got[:size]); err != nil {
				t.Fatalf("size %d: %v", size, err)
			}
			if !bytes.Equal(got[:size], block[size:2*size]) {
				t.Fatalf("size %d: other bytes", size)
			}
		}
		if n, err := client.Read(got); n > 0 || err != io.EOF {
			t.Fatalf("%d bytes and %v at the end", n, err)
		}
	}
}

// A peer that sends one byte at a time.
func TestReadBufferSingleBytes(t *testing.T) {
	client, server := readBufferPair(t, VersionTLS13, nil)
	client.SetReadAhead(true)
	server.conn.(*net.TCPConn).SetNoDelay(true)
	data := make([]byte, 3000)
	rand.New(rand.NewSource(6)).Read(data)
	var records []byte
	for start := 0; start < len(data); start += 1000 {
		records = append(records, rawRecord(t, server, recordTypeApplicationData, data[start:start+1000])...)
	}
	go func() {
		for i := range records {
			server.conn.Write(records[i : i+1])
		}
	}()
	got := make([]byte, len(data))
	if _, err := io.ReadFull(client, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("other bytes")
	}
}

// The keys change between records that one read brings, and between two reads.
func TestReadBufferKeyUpdate(t *testing.T) {
	client, server := readBufferPair(t, VersionTLS13, nil)
	client.SetReadAhead(true)
	suite := cipherSuiteTLS13ByID(server.cipherSuite)
	random := rand.New(rand.NewSource(7))
	var data, wire []byte
	for i := 0; i < 200; i++ {
		payload := make([]byte, 1+random.Intn(maxPlaintext))
		random.Read(payload)
		data = append(data, payload...)
		wire = append(wire, rawRecord(t, server, recordTypeApplicationData, payload)...)
		if i%3 == 0 {
			message, err := (&keyUpdateMsg{updateRequested: i%2 == 0}).marshal()
			if err != nil {
				t.Fatal(err)
			}
			wire = append(wire, rawRecord(t, server, recordTypeHandshake, message)...)
			server.setWriteTrafficSecret(suite, QUICEncryptionLevelInitial, suite.nextTrafficSecret(server.out.trafficSecret))
		}
	}
	go func() {
		for len(wire) > 0 {
			n := min2(1+random.Intn(200000), len(wire))
			if _, err := server.conn.Write(wire[:n]); err != nil {
				return
			}
			wire = wire[n:]
		}
	}()
	got := make([]byte, len(data))
	if _, err := io.ReadFull(client, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("other bytes")
	}
}

// The end of the stream comes behind a part of a record: that is not a clean end, wherever the
// part lies.
func TestReadBufferEndInRecord(t *testing.T) {
	for _, readAhead := range []bool{false, true} {
		for _, waits := range []bool{false, true} {
			client, server := readBufferPair(t, VersionTLS13, nil)
			client.SetReadAhead(readAhead)
			records := append(rawRecord(t, server, recordTypeApplicationData, []byte("whole")), rawRecord(t, server, recordTypeApplicationData, []byte("half"))...)
			server.conn.Write(records[:len(records)-1])
			end := func() { server.conn.(*net.TCPConn).CloseWrite() }
			if waits {
				time.AfterFunc(20*time.Millisecond, end)
			} else {
				end()
				time.Sleep(20 * time.Millisecond)
			}
			buffer := make([]byte, 100)
			if n, err := client.Read(buffer); err != nil || string(buffer[:n]) != "whole" {
				t.Fatal(string(buffer[:n]), err)
			}
			for i := 0; i < 2; i++ {
				if n, err := client.Read(buffer); n > 0 || err != io.ErrUnexpectedEOF {
					t.Fatalf("read ahead %v, waits %v: %d bytes and %v", readAhead, waits, n, err)
				}
			}
		}
	}
}

// Connections that are given up with records in their buffers take large buffers with them. There
// are never more than the limit, and the ones that are lost can be used again.
func TestReadAheadLimit(t *testing.T) {
	settle := func() {
		for i := 0; i < 5; i++ {
			runtime.GC()
			time.Sleep(5 * time.Millisecond)
		}
	}
	settle()
	if exist := readAheadBuffers.Load(); exist != 0 {
		t.Fatalf("%d large buffers before the test", exist)
	}
	data := make([]byte, 1<<20)
	rand.New(rand.NewSource(8)).Read(data)
	func() {
		var clients, servers []*Conn
		done := make(chan struct{}, 200)
		for i := 0; i < 200; i++ {
			client, server := readBufferPair(t, VersionTLS13, nil)
			client.SetReadAhead(true)
			clients, servers = append(clients, client), append(servers, server)
			go func() { server.Write(data); done <- struct{}{} }()
		}
		large := 0
		for _, client := range clients {
			got := make([]byte, 100000)
			if _, err := io.ReadFull(client, got); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, data[:len(got)]) {
				t.Fatal("other bytes")
			}
			if heldStorage(client) == readAheadBufferSize {
				large++
			}
		}
		if exist := readAheadBuffers.Load(); exist > maxReadAheadBuffers || large == 0 || large > maxReadAheadBuffers {
			t.Fatalf("%d large buffers in use, %d exist", large, exist)
		}
		for i := range clients {
			clients[i].conn.Close()
			servers[i].conn.Close()
			<-done
		}
	}()
	settle()
	if exist := readAheadBuffers.Load(); exist != 0 {
		t.Fatalf("%d large buffers of closed connections left", exist)
	}
}
