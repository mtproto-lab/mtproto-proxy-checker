package mtproto

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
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
	protoPaddedIntermediate uint32 = 0xdddddddd
	ctorReqPQMulti          uint32 = 0xbe7e8ef1
	ctorResPQ               uint32 = 0x05162463
)

// DeriveObfuscated2Streams derives AES-256-CTR encrypt and decrypt cipher streams from the 64-byte init packet.
func DeriveObfuscated2Streams(init *[64]byte, coreKey [16]byte) (cipher.Stream, cipher.Stream, error) {
	encHash := sha256.New()
	encHash.Write(init[8:40])
	encHash.Write(coreKey[:])
	encKey := encHash.Sum(nil)
	encIV := init[40:56]

	var rev [48]byte
	for i := 0; i < 48; i++ {
		rev[i] = init[55-i]
	}
	decHash := sha256.New()
	decHash.Write(rev[0:32])
	decHash.Write(coreKey[:])
	decKey := decHash.Sum(nil)
	decIV := rev[32:48]

	eb, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, nil, err
	}
	db, err := aes.NewCipher(decKey)
	if err != nil {
		return nil, nil, err
	}

	return cipher.NewCTR(eb, encIV), cipher.NewCTR(db, decIV), nil
}

// ProbeRelay executes an obfuscated2 + req_pq_multi probe against DC2 and validates resPQ.
func ProbeRelay(ctx context.Context, rw io.ReadWriter, coreKey [16]byte, dc int16) (time.Duration, error) {
	if deadlineSetter, ok := rw.(interface{ SetDeadline(time.Time) error }); ok {
		if d, has := ctx.Deadline(); has {
			_ = deadlineSetter.SetDeadline(d)
			defer func() { _ = deadlineSetter.SetDeadline(time.Time{}) }()
		}
	}

	init, err := buildInitPacket(protoPaddedIntermediate, dc)
	if err != nil {
		return 0, err
	}

	enc, dec, err := DeriveObfuscated2Streams(&init, coreKey)
	if err != nil {
		return 0, err
	}

	var encryptedInit [64]byte
	copy(encryptedInit[:], init[:])
	enc.XORKeyStream(encryptedInit[:], init[:])
	// Preserve first 56 bytes in plaintext; only bytes 56..64 are encrypted in the obfuscated2 header.
	copy(encryptedInit[:56], init[:56])

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return 0, err
	}
	reqPacket := buildReqPQMultiPacket(nonce)

	var frame bytes.Buffer
	_ = binary.Write(&frame, binary.LittleEndian, uint32(len(reqPacket)))
	frame.Write(reqPacket)

	encFrame := make([]byte, frame.Len())
	enc.XORKeyStream(encFrame, frame.Bytes())

	start := time.Now()
	if _, err := rw.Write(append(encryptedInit[:], encFrame...)); err != nil {
		return 0, fmt.Errorf("write obfuscated2 req_pq_multi: %w", err)
	}

	var lenBuf [4]byte
	if _, err := io.ReadFull(rw, lenBuf[:]); err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return 0, fmt.Errorf("timeout waiting for resPQ from Telegram DC: %w", err)
		}
		return 0, fmt.Errorf("read resPQ length: %w", err)
	}
	dec.XORKeyStream(lenBuf[:], lenBuf[:])
	respLen := binary.LittleEndian.Uint32(lenBuf[:])
	if respLen < 40 || respLen > 65536 {
		return 0, fmt.Errorf("invalid MTProto response frame length %d", respLen)
	}

	resp := make([]byte, respLen)
	if _, err := io.ReadFull(rw, resp); err != nil {
		return 0, fmt.Errorf("read resPQ payload: %w", err)
	}
	dec.XORKeyStream(resp, resp)

	// Unencrypted MTProto response: auth_key_id(8) + msg_id(8) + msg_len(4) + ctor(4) + nonce(16)
	authKeyID := binary.LittleEndian.Uint64(resp[0:8])
	if authKeyID != 0 {
		return 0, fmt.Errorf("unexpected auth_key_id %d in resPQ", authKeyID)
	}
	ctor := binary.LittleEndian.Uint32(resp[20:24])
	if ctor != ctorResPQ {
		return 0, fmt.Errorf("unexpected MTProto constructor 0x%08x (expected resPQ 0x%08x)", ctor, ctorResPQ)
	}
	if !bytes.Equal(resp[24:40], nonce[:]) {
		return 0, errors.New("resPQ nonce mismatch")
	}

	return time.Since(start), nil
}

func buildInitPacket(protoTag uint32, dc int16) ([64]byte, error) {
	var init [64]byte
	for {
		if _, err := rand.Read(init[:]); err != nil {
			return init, err
		}
		if init[0] == 0xef {
			continue
		}
		first4 := binary.BigEndian.Uint32(init[0:4])
		if first4 == 0x48454144 || first4 == 0x504f5354 || first4 == 0x47455420 ||
			first4 == 0x4f505449 || first4 == 0xeeeeeeee || first4 == 0xdddddddd {
			continue
		}
		if binary.BigEndian.Uint32(init[4:8]) == 0 {
			continue
		}
		break
	}
	binary.LittleEndian.PutUint32(init[56:60], protoTag)
	binary.LittleEndian.PutUint16(init[60:62], uint16(dc))
	return init, nil
}

func buildReqPQMultiPacket(nonce [16]byte) []byte {
	var pkt bytes.Buffer
	_ = binary.Write(&pkt, binary.LittleEndian, uint64(0)) // auth_key_id = 0
	msgID := uint64(time.Now().Unix()) << 32
	_ = binary.Write(&pkt, binary.LittleEndian, msgID)
	_ = binary.Write(&pkt, binary.LittleEndian, uint32(20)) // body len
	_ = binary.Write(&pkt, binary.LittleEndian, ctorReqPQMulti)
	pkt.Write(nonce[:])
	return pkt.Bytes()
}
