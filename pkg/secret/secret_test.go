package secret

import (
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func TestParseAndDecodeEEHex(t *testing.T) {
	core := "0123456789abcdef0123456789abcdef"
	sniHex := hex.EncodeToString([]byte("example.com"))
	link := "tg://proxy?server=198.51.100.42&amp;port=443&amp;secret=ee" + core + sniHex

	parsed, err := ParseLink(link)
	if err != nil {
		t.Fatalf("ParseLink failed: %v", err)
	}
	if parsed.Host != "198.51.100.42" || parsed.Port != 443 {
		t.Fatalf("unexpected host/port: %s:%d", parsed.Host, parsed.Port)
	}
	if parsed.HostKind != HostIPv4 || parsed.DNSRisk {
		t.Fatalf("expected IPv4 without DNSRisk, got kind=%s dns_risk=%v", parsed.HostKind, parsed.DNSRisk)
	}
	if parsed.Secret.Kind != KindEE || parsed.Secret.SNI != "example.com" {
		t.Fatalf("unexpected secret: %+v", parsed.Secret)
	}
	if parsed.Secret.CoreKeyHex != core {
		t.Fatalf("expected core key %s, got %s", core, parsed.Secret.CoreKeyHex)
	}
}

func TestDecodeBase64URLAndDomainRisk(t *testing.T) {
	raw := append([]byte{0xee}, make([]byte, 16)...)
	raw = append(raw, []byte("www.iana.org")...)
	b64 := base64.RawURLEncoding.EncodeToString(raw)

	link := "https://t.me/proxy?server=proxy.example.com&port=8443&secret=" + b64
	parsed, err := ParseLink(link)
	if err != nil {
		t.Fatalf("ParseLink base64url failed: %v", err)
	}
	if parsed.Secret.Encoding != EncodingBase64URL {
		t.Fatalf("expected base64url encoding, got %s", parsed.Secret.Encoding)
	}
	if parsed.Secret.SNI != "www.iana.org" {
		t.Fatalf("expected SNI www.iana.org, got %s", parsed.Secret.SNI)
	}
	if parsed.HostKind != HostDomain || !parsed.DNSRisk {
		t.Fatalf("expected HostDomain with DNSRisk=true")
	}
}

func TestDecodeClassicAndDD(t *testing.T) {
	classic, err := DecodeSecret("00112233445566778899aabbccddeeff")
	if err != nil || classic.Kind != KindClassic {
		t.Fatalf("expected classic, got %+v err=%v", classic, err)
	}
	dd, err := DecodeSecret("dd00112233445566778899aabbccddeeff")
	if err != nil || dd.Kind != KindDD {
		t.Fatalf("expected dd, got %+v err=%v", dd, err)
	}
}

func TestBuildEESecretRoundTrip(t *testing.T) {
	var key [16]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	bundle, err := BuildEESecret(key, "https://Example.COM/", "2001:db8::1", 443)
	if err != nil {
		t.Fatalf("BuildEESecret failed: %v", err)
	}
	parsed, err := ParseLink(bundle.TGLink)
	if err != nil {
		t.Fatalf("ParseLink on generated link failed: %v", err)
	}
	if parsed.HostKind != HostIPv6 || parsed.DNSRisk {
		t.Fatalf("expected IPv6 without DNSRisk, got %+v", parsed)
	}
	if parsed.Secret.SNI != "example.com" || parsed.Secret.CoreKeyHex != bundle.CoreKeyHex {
		t.Fatalf("round-trip mismatch: %+v", parsed.Secret)
	}
}
