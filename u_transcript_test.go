// Copyright 2026 uTLS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

// TestServerCertificateTranscript: the client puts a server's Certificate into the
// transcript as it received it, also after a CertificateRequest. A server may send the
// extensions of a CertificateEntry in another order than this library marshals them
// (BoringSSL sends signed_certificate_timestamp before status_request), extensions on an
// intermediate certificate, or unknown ones; marshalling the parsed message again would give
// other bytes, and the server's CertificateVerify, made over the transcript of the bytes it
// sent, would not verify ("tls: invalid signature by the server certificate").
func TestServerCertificateTranscript(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ocsp := []byte("an OCSP response")
	sct := []byte("a signed certificate timestamp")
	statusRequest := func(b *cryptobyte.Builder) {
		b.AddUint16(extensionStatusRequest)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint8(statusTypeOCSP)
			b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(ocsp) })
		})
	}
	signedTimestamps := func(b *cryptobyte.Builder) {
		b.AddUint16(extensionSCT)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(sct) })
			})
		})
	}
	unknown := func(b *cryptobyte.Builder) {
		b.AddUint16(0xfafa)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte{1, 2, 3}) })
	}
	// a Certificate message: entries, each one the certificate and its extensions
	certificateMsg := func(entries ...[]func(*cryptobyte.Builder)) []byte {
		var b cryptobyte.Builder
		b.AddUint8(typeCertificate)
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint8(0) // certificate_request_context
			b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
				for _, extensions := range entries {
					b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(certificate) })
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						for _, extension := range extensions {
							extension(b)
						}
					})
				}
			})
		})
		return b.BytesOrPanic()
	}
	// a CertificateRequest with signature_algorithms and an unknown extension
	certificateRequestMsg := func() []byte {
		var b cryptobyte.Builder
		b.AddUint8(typeCertificateRequest)
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint8(0) // certificate_request_context
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				unknown(b)
				b.AddUint16(extensionSignatureAlgorithms)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(uint16(ECDSAWithP256AndSHA256)) })
				})
			})
		})
		return b.BytesOrPanic()
	}
	type extensions = []func(*cryptobyte.Builder)
	for _, test := range []struct {
		name     string
		messages [][]byte
		stapled  bool // the leaf carries the OCSP response
	}{
		{"status_request first", [][]byte{certificateMsg(extensions{statusRequest, signedTimestamps})}, true},
		{"signed_certificate_timestamp first", [][]byte{certificateMsg(extensions{signedTimestamps, statusRequest})}, true},
		{"unknown extension", [][]byte{certificateMsg(extensions{unknown, statusRequest})}, true},
		{"extension of an intermediate", [][]byte{certificateMsg(extensions{}, extensions{statusRequest})}, false},
		{"after a certificate request", [][]byte{certificateRequestMsg(), certificateMsg(extensions{signedTimestamps, statusRequest})}, true},
	} {
		for _, withUConn := range []bool{false, true} {
			name := test.name
			if withUConn {
				name += ", certificate compression offered"
			}
			t.Run(name, func(t *testing.T) {
				// the server's transcript: the messages as sent, then its CertificateVerify over it
				serverTranscript := sha256.New()
				for _, message := range test.messages {
					serverTranscript.Write(message)
				}
				digest := sha256.Sum256(signedMessage(serverSignatureContext, serverTranscript))
				signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
				if err != nil {
					t.Fatal(err)
				}
				certificateVerify, err := (&certificateVerifyMsg{
					hasSignatureAlgorithm: true,
					signatureAlgorithm:    ECDSAWithP256AndSHA256,
					signature:             signature,
				}).marshal()
				if err != nil {
					t.Fatal(err)
				}

				// the client, the messages already decrypted in its handshake buffer; alerts
				// go to a pipe nobody reads but this test
				clientEnd, serverEnd := net.Pipe()
				defer clientEnd.Close()
				defer serverEnd.Close()
				go io.Copy(io.Discard, serverEnd)
				c := &Conn{
					conn:     clientEnd,
					config:   &Config{InsecureSkipVerify: true},
					isClient: true,
					vers:     VersionTLS13,
					haveVers: true,
				}
				for _, message := range test.messages {
					c.hand.Write(message)
				}
				c.hand.Write(certificateVerify)
				hs := &clientHandshakeStateTLS13{
					c:          c,
					hello:      &clientHelloMsg{supportedSignatureAlgorithms: []SignatureScheme{ECDSAWithP256AndSHA256}},
					transcript: sha256.New(),
				}
				if withUConn {
					hs.uconn = &UConn{
						Conn:                c,
						Extensions:          []TLSExtension{&UtlsCompressCertExtension{Algorithms: []CertCompressionAlgo{CertCompressionZlib}}},
						certCompressionAlgs: []CertCompressionAlgo{CertCompressionZlib},
					}
				}
				err = hs.readServerCertificate()
				if err != nil {
					t.Fatal(err)
				}
				if test.stapled != (string(c.ocspResponse) == string(ocsp)) {
					t.Errorf("OCSP response %q, stapled: %v", c.ocspResponse, test.stapled)
				}
			})
		}
	}
}
