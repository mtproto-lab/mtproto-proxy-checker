package mtproto

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestProbeRelaySuccess(t *testing.T) {
	var coreKey [16]byte
	for i := range coreKey {
		coreKey[i] = byte(i + 3)
	}

	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	go func() {
		var init [64]byte
		if _, err := io.ReadFull(s, init[:]); err != nil {
			return
		}
		// From server side: client's enc is server's dec, client's dec is server's enc.
		srvDec, srvEnc, err := DeriveObfuscated2Streams(&init, coreKey)
		if err != nil {
			return
		}
		var dummy [64]byte
		srvDec.XORKeyStream(dummy[:], init[:])

		var lenBuf [4]byte
		if _, err := io.ReadFull(s, lenBuf[:]); err != nil {
			return
		}
		srvDec.XORKeyStream(lenBuf[:], lenBuf[:])
		n := binary.LittleEndian.Uint32(lenBuf[:])
		req := make([]byte, n)
		if _, err := io.ReadFull(s, req); err != nil {
			return
		}
		srvDec.XORKeyStream(req, req)

		nonce := req[24:40]
		var respBody bytes.Buffer
		_ = binary.Write(&respBody, binary.LittleEndian, uint64(0))
		_ = binary.Write(&respBody, binary.LittleEndian, uint64(4))
		_ = binary.Write(&respBody, binary.LittleEndian, uint32(20))
		_ = binary.Write(&respBody, binary.LittleEndian, ctorResPQ)
		respBody.Write(nonce)

		var out bytes.Buffer
		_ = binary.Write(&out, binary.LittleEndian, uint32(respBody.Len()))
		out.Write(respBody.Bytes())
		encOut := make([]byte, out.Len())
		srvEnc.XORKeyStream(encOut, out.Bytes())
		_, _ = s.Write(encOut)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rtt, err := ProbeRelay(ctx, c, coreKey, 2)
	if err != nil {
		t.Fatalf("ProbeRelay failed: %v", err)
	}
	if rtt < 0 {
		t.Fatalf("unexpected negative RTT: %v", rtt)
	}
}
