package faketls

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	recordChangeCipherSpec byte = 0x14
	recordAlert            byte = 0x15
	recordHandshake        byte = 0x16
	recordApplicationData  byte = 0x17

	handshakeClientHello byte = 0x01
	handshakeServerHello byte = 0x02
	handshakeCertificate byte = 0x0b
)

// BuildClientHello constructs a Fake-TLS ClientHello record signed with HMAC-SHA256(coreKey).
func BuildClientHello(coreKey [16]byte, sni string, now time.Time) ([]byte, [32]byte, error) {
	if sni == "" {
		return nil, [32]byte{}, errors.New("empty SNI")
	}

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, [32]byte{}, err
	}
	pub := priv.PublicKey().Bytes()

	var sessionID [32]byte
	if _, err := rand.Read(sessionID[:]); err != nil {
		return nil, [32]byte{}, err
	}

	var exts bytes.Buffer
	// 0x0000: server_name (SNI)
	writeExtSNI(&exts, sni)
	// 0x000a: supported_groups (X25519, secp256r1)
	writeExtUint16List(&exts, 0x000a, []uint16{0x001d, 0x0017})
	// 0x000d: signature_algorithms
	writeExtUint16List(&exts, 0x000d, []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501})
	// 0x0010: ALPN (h2, http/1.1)
	writeExtALPN(&exts, []string{"h2", "http/1.1"})
	// 0x002b: supported_versions (TLS 1.3, TLS 1.2)
	writeExtSupportedVersions(&exts, []uint16{0x0304, 0x0303})
	// 0x0033: key_share (X25519)
	writeExtKeyShare(&exts, 0x001d, pub)

	// Pad ClientHello record to 517 bytes (standard Chrome-style length)
	baseBodyLen := 2 + 32 + 1 + 32 + 2 + 10 + 2 + 2 + exts.Len()
	totalWithoutPad := 5 + 4 + baseBodyLen
	if totalWithoutPad < 517 {
		padLen := 517 - totalWithoutPad - 4
		if padLen > 0 {
			writeExtPadding(&exts, padLen)
		}
	}

	var helloBody bytes.Buffer
	helloBody.Write([]byte{0x03, 0x03}) // legacy_version TLS 1.2
	randomOffsetInBody := helloBody.Len()
	helloBody.Write(make([]byte, 32)) // zeroed Random
	helloBody.WriteByte(32)
	helloBody.Write(sessionID[:])
	// cipher_suites (5 suites = 10 bytes)
	_ = binary.Write(&helloBody, binary.BigEndian, uint16(10))
	for _, cs := range []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f} {
		_ = binary.Write(&helloBody, binary.BigEndian, cs)
	}
	helloBody.Write([]byte{0x01, 0x00}) // compression_methods: null
	_ = binary.Write(&helloBody, binary.BigEndian, uint16(exts.Len()))
	helloBody.Write(exts.Bytes())

	var record bytes.Buffer
	record.Write([]byte{recordHandshake, 0x03, 0x01})
	hsLen := 4 + helloBody.Len()
	_ = binary.Write(&record, binary.BigEndian, uint16(hsLen))
	record.WriteByte(handshakeClientHello)
	writeUint24(&record, uint32(helloBody.Len()))
	record.Write(helloBody.Bytes())

	raw := record.Bytes()
	randomOffset := 5 + 4 + randomOffsetInBody

	mac := hmac.New(sha256.New, coreKey[:])
	mac.Write(raw)
	sum := mac.Sum(nil)
	var clientRandom [32]byte
	copy(clientRandom[:], sum)

	ts := uint32(now.Unix())
	var tsBytes [4]byte
	binary.LittleEndian.PutUint32(tsBytes[:], ts)
	for i := 0; i < 4; i++ {
		clientRandom[28+i] ^= tsBytes[i]
	}

	copy(raw[randomOffset:randomOffset+32], clientRandom[:])
	return raw, clientRandom, nil
}

// TLSConn wraps a net.Conn with Fake-TLS ApplicationData framing after Handshake succeeds.
type TLSConn struct {
	conn net.Conn
	buf  bytes.Buffer
}

func (c *TLSConn) Read(p []byte) (int, error) {
	for c.buf.Len() == 0 {
		typ, payload, _, err := readTLSRecord(c.conn)
		if err != nil {
			return 0, err
		}
		switch typ {
		case recordApplicationData:
			c.buf.Write(payload)
		case recordChangeCipherSpec:
			continue
		case recordAlert:
			return 0, errors.New("received TLS alert from proxy")
		default:
			return 0, fmt.Errorf("unexpected TLS record type 0x%02x", typ)
		}
	}
	return c.buf.Read(p)
}

func (c *TLSConn) Write(p []byte) (int, error) {
	const maxChunk = 16384
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > maxChunk {
			n = maxChunk
		}
		var rec [5]byte
		rec[0] = recordApplicationData
		rec[1] = 0x03
		rec[2] = 0x03
		binary.BigEndian.PutUint16(rec[3:5], uint16(n))
		if _, err := c.conn.Write(append(rec[:], p[:n]...)); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (c *TLSConn) Close() error {
	return c.conn.Close()
}

// Handshake performs the Fake-TLS ClientHello and verifies ServerHello HMAC.
func Handshake(ctx context.Context, conn net.Conn, coreKey [16]byte, sni string, now time.Time) (*TLSConn, time.Duration, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}

	helloBytes, clientRandom, err := BuildClientHello(coreKey, sni, now)
	if err != nil {
		return nil, 0, err
	}

	start := time.Now()
	if _, err := conn.Write(helloBytes); err != nil {
		return nil, 0, fmt.Errorf("write ClientHello: %w", err)
	}

	shType, shPayload, shRecord, err := readTLSRecord(conn)
	if err != nil {
		return nil, 0, fmt.Errorf("read ServerHello: %w", err)
	}
	if shType == recordAlert {
		return nil, 0, errors.New("server rejected ClientHello with TLS alert (wrong secret or clock skew)")
	}
	if shType != recordHandshake || len(shPayload) < 38 || shPayload[0] != handshakeServerHello {
		return nil, 0, fmt.Errorf("expected ServerHello handshake record, got type=0x%02x", shType)
	}

	var serverRandom [32]byte
	copy(serverRandom[:], shPayload[6:38])

	// Zero out ServerHello.Random in the record copy: record header (5) + handshake header (4) + version (2) = 11
	zeroedSH := append([]byte(nil), shRecord...)
	clear(zeroedSH[11:43])

	// Variant A: HMAC over clientRandom || ServerHello(zeroed)
	if verifyServerHMAC(coreKey, clientRandom, serverRandom, zeroedSH) {
		rtt := time.Since(start)
		if err := sendClientCCS(conn); err != nil {
			return nil, 0, err
		}
		return &TLSConn{conn: conn}, rtt, nil
	}

	// Variant B (standard telemt/mtg/MTProxy): HMAC over clientRandom || full server flight (ServerHello + CCS + AppData)
	var flightZeroed bytes.Buffer
	flightZeroed.Write(zeroedSH)

	for i := 0; i < 4; i++ {
		t, payload, rawRec, rerr := readTLSRecord(conn)
		if rerr != nil {
			return nil, 0, fmt.Errorf("read Fake-TLS flight record %d: %w", i+1, rerr)
		}
		if t == recordHandshake && len(payload) > 0 && payload[0] == handshakeCertificate {
			return nil, 0, errors.New("received plain TLS Certificate (cover-splice or wrong secret)")
		}
		if t == recordAlert {
			return nil, 0, errors.New("received TLS alert during ServerHello flight")
		}
		flightZeroed.Write(rawRec)
		if t == recordApplicationData {
			break
		}
	}

	if !verifyServerHMAC(coreKey, clientRandom, serverRandom, flightZeroed.Bytes()) {
		return nil, 0, errors.New("Fake-TLS ServerHello HMAC mismatch (wrong secret, clock skew, or non-MTProto TLS server)")
	}

	rtt := time.Since(start)
	if err := sendClientCCS(conn); err != nil {
		return nil, 0, err
	}
	return &TLSConn{conn: conn}, rtt, nil
}

func sendClientCCS(conn net.Conn) error {
	_, err := conn.Write([]byte{recordChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01})
	return err
}

func verifyServerHMAC(coreKey [16]byte, clientRandom, serverRandom [32]byte, flightZeroed []byte) bool {
	mac := hmac.New(sha256.New, coreKey[:])
	mac.Write(clientRandom[:])
	mac.Write(flightZeroed)
	return hmac.Equal(mac.Sum(nil), serverRandom[:])
}

func readTLSRecord(r io.Reader) (byte, []byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, nil, err
	}
	length := int(binary.BigEndian.Uint16(hdr[3:5]))
	if length > 32768 {
		return 0, nil, nil, fmt.Errorf("TLS record too large: %d", length)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, nil, err
	}
	full := make([]byte, 5+length)
	copy(full[:5], hdr[:])
	copy(full[5:], payload)
	return hdr[0], payload, full, nil
}

func writeUint24(buf *bytes.Buffer, v uint32) {
	buf.WriteByte(byte(v >> 16))
	buf.WriteByte(byte(v >> 8))
	buf.WriteByte(byte(v))
}

func writeExtSNI(buf *bytes.Buffer, sni string) {
	entryLen := 1 + 2 + len(sni)
	listLen := entryLen
	extLen := 2 + listLen
	_ = binary.Write(buf, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(buf, binary.BigEndian, uint16(extLen))
	_ = binary.Write(buf, binary.BigEndian, uint16(listLen))
	buf.WriteByte(0x00) // host_name
	_ = binary.Write(buf, binary.BigEndian, uint16(len(sni)))
	buf.WriteString(sni)
}

func writeExtUint16List(buf *bytes.Buffer, extType uint16, vals []uint16) {
	listBytes := len(vals) * 2
	_ = binary.Write(buf, binary.BigEndian, extType)
	_ = binary.Write(buf, binary.BigEndian, uint16(2+listBytes))
	_ = binary.Write(buf, binary.BigEndian, uint16(listBytes))
	for _, v := range vals {
		_ = binary.Write(buf, binary.BigEndian, v)
	}
}

func writeExtALPN(buf *bytes.Buffer, protos []string) {
	var list bytes.Buffer
	for _, p := range protos {
		list.WriteByte(byte(len(p)))
		list.WriteString(p)
	}
	_ = binary.Write(buf, binary.BigEndian, uint16(0x0010))
	_ = binary.Write(buf, binary.BigEndian, uint16(2+list.Len()))
	_ = binary.Write(buf, binary.BigEndian, uint16(list.Len()))
	buf.Write(list.Bytes())
}

func writeExtSupportedVersions(buf *bytes.Buffer, versions []uint16) {
	listBytes := len(versions) * 2
	_ = binary.Write(buf, binary.BigEndian, uint16(0x002b))
	_ = binary.Write(buf, binary.BigEndian, uint16(1+listBytes))
	buf.WriteByte(byte(listBytes))
	for _, v := range versions {
		_ = binary.Write(buf, binary.BigEndian, v)
	}
}

func writeExtKeyShare(buf *bytes.Buffer, group uint16, pub []byte) {
	entryLen := 2 + 2 + len(pub)
	_ = binary.Write(buf, binary.BigEndian, uint16(0x0033))
	_ = binary.Write(buf, binary.BigEndian, uint16(2+entryLen))
	_ = binary.Write(buf, binary.BigEndian, uint16(entryLen))
	_ = binary.Write(buf, binary.BigEndian, group)
	_ = binary.Write(buf, binary.BigEndian, uint16(len(pub)))
	buf.Write(pub)
}

func writeExtPadding(buf *bytes.Buffer, padLen int) {
	_ = binary.Write(buf, binary.BigEndian, uint16(0x0015))
	_ = binary.Write(buf, binary.BigEndian, uint16(padLen))
	buf.Write(make([]byte, padLen))
}
