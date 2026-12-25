package tls

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// A TLS 1.2 server may ask for a new handshake at any time (HelloRequest). A client with the
// hello of a browser answers with no_renegotiation and the connection ends with an error,
// whichever call reads the record: UConn.Read, or the read of the embedded Conn, which a program
// comes to when it holds the *Conn (sing-box's read waiter does).
func TestUTLSHelloRequestIsRefused(t *testing.T) {
	for _, hello := range []ClientHelloID{
		HelloChrome_Auto, HelloFirefox_Auto, HelloEdge_Auto, HelloSafari_Auto, HelloIOS_Auto,
		HelloAndroid_11_OkHttp, HelloRandomizedALPN, HelloGolang,
	} {
		for _, reader := range []string{"UConn", "Conn"} {
			t.Run(hello.Client+"-"+hello.Version+"/"+reader, func(t *testing.T) {
				clientSide, serverSide := localPipe(t)
				defer clientSide.Close()
				defer serverSide.Close()
				serverConfig := testConfig.Clone()
				serverConfig.MaxVersion = VersionTLS12
				server := Server(serverSide, serverConfig)
				handshake := make(chan error, 1)
				go func() { handshake <- server.Handshake() }()
				client := UClient(clientSide, &Config{InsecureSkipVerify: true, ServerName: "example.golang"}, hello)
				if err := client.Handshake(); err != nil {
					t.Fatal(err)
				}
				if err := <-handshake; err != nil {
					t.Fatal(err)
				}
				clientSide.SetDeadline(time.Now().Add(10 * time.Second))
				serverSide.SetDeadline(time.Now().Add(10 * time.Second))

				// data in front of the request arrives as always
				if _, err := server.Write([]byte("data")); err != nil {
					t.Fatal(err)
				}
				server.out.Lock()
				_, err := server.writeRecordLocked(recordTypeHandshake, []byte{typeHelloRequest, 0, 0, 0})
				server.out.Unlock()
				if err != nil {
					t.Fatal(err)
				}
				var conn net.Conn = client
				if reader == "Conn" {
					conn = client.Conn
				}
				data := make([]byte, 16)
				n, err := conn.Read(data)
				if err != nil || string(data[:n]) != "data" {
					t.Fatalf("the data in front of the request: %q, %v", data[:n], err)
				}
				_, err = conn.Read(data)
				if err == nil || !strings.Contains(err.Error(), "no renegotiation") {
					t.Fatalf("the read returned %v, not the refusal", err)
				}
				if _, err = conn.Write([]byte("more")); err == nil {
					t.Fatal("the connection still takes data")
				}

				record := make([]byte, recordHeaderLen)
				if _, err = io.ReadFull(serverSide, record); err != nil {
					t.Fatal(err)
				}
				record = append(record, make([]byte, int(record[3])<<8|int(record[4]))...)
				if _, err = io.ReadFull(serverSide, record[recordHeaderLen:]); err != nil {
					t.Fatal(err)
				}
				server.in.Lock()
				alertBytes, kind, err := server.in.decrypt(record)
				server.in.Unlock()
				if err != nil {
					t.Fatal(err)
				}
				if kind != recordTypeAlert || !bytes.Equal(alertBytes, []byte{alertLevelWarning, byte(alertNoRenegotiation)}) {
					t.Fatalf("the server got a record of type %d with %x, not no_renegotiation", kind, alertBytes)
				}
			})
		}
	}
}
