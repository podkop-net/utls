package tls

import (
	"io"
	"net"
	"testing"
	"time"
)

// recordedConn keeps what is written to it, record by record.
type recordedConn struct {
	net.Conn
	written []byte
}

func (c *recordedConn) Write(b []byte) (int, error) {
	c.written = append(c.written, b...)
	return c.Conn.Write(b)
}

func (c *recordedConn) recordSizes(t *testing.T) (sizes []int) {
	data := c.written
	for len(data) > 0 {
		if len(data) < recordHeaderLen {
			t.Fatal("a part of a record header at the end")
		}
		n := recordHeaderLen + int(data[3])<<8 + int(data[4])
		if len(data) < n {
			t.Fatal("a part of a record at the end")
		}
		sizes = append(sizes, n)
		data = data[n:]
	}
	return
}

// The end of a client with CloseNotifyDisabled: Close without an alert, the data
// before it arrives (a server of this package, as of crypto/tls, takes a FIN between
// two records for the end), and CloseWrite is still seen as the end of the writing side.
func TestCloseNotifyDisabled(t *testing.T) {
	const alertSize = recordHeaderLen + 2 + 1 + 16 // TLS 1.3: the alert, its type, the tag
	for _, test := range []struct {
		name     string
		disabled bool
		half     bool
		alert    bool
	}{
		{name: "close", alert: true},
		{name: "close, disabled", disabled: true},
		{name: "half close", half: true, alert: true},
		{name: "half close, disabled", disabled: true, half: true, alert: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			listener := newLocalListener(t)
			defer listener.Close()
			type result struct {
				data []byte
				err  error
			}
			results := make(chan result, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					results <- result{err: err}
					return
				}
				defer conn.Close()
				server := Server(conn, testConfig.Clone())
				data, err := io.ReadAll(server)
				if test.half && err == nil {
					_, err = server.Write([]byte("answer"))
				}
				results <- result{data, err}
			}()
			raw, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			recorded := &recordedConn{Conn: raw}
			config := testConfig.Clone()
			config.CloseNotifyDisabled = test.disabled
			client := UClient(recorded, config, HelloChrome_Auto)
			defer client.Close()
			if err = client.Handshake(); err != nil {
				t.Fatal(err)
			}
			if _, err = client.Write([]byte("data")); err != nil {
				t.Fatal(err)
			}
			if test.half {
				if err = client.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				answer := make([]byte, 6)
				if _, err = io.ReadFull(client, answer); err != nil || string(answer) != "answer" {
					t.Fatalf("after the half close: %q %v", answer, err)
				}
			}
			if err = client.Close(); err != nil {
				t.Fatal(err)
			}
			got := <-results
			if string(got.data) != "data" || got.err != nil {
				t.Fatalf("the server got %q, %v", got.data, got.err)
			}
			sizes := recorded.recordSizes(t)
			if alert := sizes[len(sizes)-1] == alertSize; alert != test.alert {
				t.Fatalf("alert at the end: %v, records %v", alert, sizes)
			}
		})
	}
}
