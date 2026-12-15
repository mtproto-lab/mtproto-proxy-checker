package faketls

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func buildMockServerFlight(coreKey [16]byte, clientRandom [32]byte, includeCCSAndApp bool) []byte {
	// Minimal ServerHello: version(2) + random(32) + sessionIDLen(1) + cipher(2) + comp(1) = 38 bytes
	var shBody bytes.Buffer
	shBody.Write([]byte{0x03, 0x03})
	shBody.Write(make([]byte, 32)) // zeroed random
	shBody.WriteByte(0x00)
	shBody.Write([]byte{0x13, 0x01})
	shBody.WriteByte(0x00)

	var shRec bytes.Buffer
	shRec.Write([]byte{recordHandshake, 0x03, 0x03})
	_ = binary.Write(&shRec, binary.BigEndian, uint16(4+shBody.Len()))
	shRec.WriteByte(handshakeServerHello)
	writeUint24(&shRec, uint32(shBody.Len()))
	shRec.Write(shBody.Bytes())

	var flight bytes.Buffer
	flight.Write(shRec.Bytes())
	if includeCCSAndApp {
		flight.Write([]byte{recordChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01})
		flight.Write([]byte{recordApplicationData, 0x03, 0x03, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8})
	}

	raw := flight.Bytes()
	mac := hmac.New(sha256.New, coreKey[:])
	mac.Write(clientRandom[:])
	mac.Write(raw)
	copy(raw[11:43], mac.Sum(nil))
	return raw
}

func TestHandshakeValidAndInvalidSecret(t *testing.T) {
	var serverKey, wrongKey [16]byte
	for i := range serverKey {
		serverKey[i] = byte(i + 10)
		wrongKey[i] = byte(i + 99)
	}

	t.Run("valid_full_flight", func(t *testing.T) {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()

		go func() {
			_, payload, _, err := readTLSRecord(s)
			if err != nil {
				return
			}
			var cr [32]byte
			copy(cr[:], payload[6:38])
			_, _ = s.Write(buildMockServerFlight(serverKey, cr, true))
			// Drain client CCS
			_, _, _, _ = readTLSRecord(s)
		}()

		conn, _, err := Handshake(context.Background(), c, serverKey, "example.com", time.Now())
		if err != nil {
			t.Fatalf("expected valid handshake, got %v", err)
		}
		if conn == nil {
			t.Fatal("expected non-nil TLSConn")
		}
	})

	t.Run("wrong_secret_rejected", func(t *testing.T) {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()

		go func() {
			_, payload, _, err := readTLSRecord(s)
			if err != nil {
				return
			}
			var cr [32]byte
			copy(cr[:], payload[6:38])
			_, _ = s.Write(buildMockServerFlight(serverKey, cr, true))
		}()

		_, _, err := Handshake(context.Background(), c, wrongKey, "example.com", time.Now())
		if err == nil {
			t.Fatal("expected HMAC mismatch error for wrong secret")
		}
	})

	t.Run("cover_splice_certificate_rejected", func(t *testing.T) {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()

		go func() {
			_, payload, _, err := readTLSRecord(s)
			if err != nil {
				return
			}
			var cr [32]byte
			copy(cr[:], payload[6:38])
			// Send unauthenticated ServerHello + plain Certificate record (like TLS cover splice)
			flight := buildMockServerFlight(wrongKey, cr, false)
			certRec := []byte{recordHandshake, 0x03, 0x03, 0x00, 0x08, handshakeCertificate, 0x00, 0x00, 0x04, 0, 0, 0, 0}
			_, _ = s.Write(append(flight, certRec...))
		}()

		_, _, err := Handshake(context.Background(), c, serverKey, "example.com", time.Now())
		if err == nil {
			t.Fatal("expected rejection for plain Certificate cover-splice")
		}
	})
}
