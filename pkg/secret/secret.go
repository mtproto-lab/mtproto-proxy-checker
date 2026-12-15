package secret

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

type SecretKind string

const (
	KindClassic SecretKind = "classic"
	KindDD      SecretKind = "dd"
	KindEE      SecretKind = "ee"
)

type HostKind string

const (
	HostIPv4   HostKind = "ipv4"
	HostIPv6   HostKind = "ipv6"
	HostDomain HostKind = "domain"
)

type SecretEncoding string

const (
	EncodingHex       SecretEncoding = "hex"
	EncodingBase64URL SecretEncoding = "base64url"
)

type SecretInfo struct {
	Raw         string         `json:"raw"`
	Encoding    SecretEncoding `json:"encoding"`
	Kind        SecretKind     `json:"kind"`
	CoreKey     [16]byte       `json:"-"`
	CoreKeyHex  string         `json:"core_key_hex"`
	SNI         string         `json:"sni,omitempty"`
	HexFull     string         `json:"hex_full"`
	Base64Full  string         `json:"base64url_full"`
}

type ProxyLink struct {
	Raw      string     `json:"raw"`
	Scheme   string     `json:"scheme"`
	Host     string     `json:"host"`
	HostKind HostKind   `json:"host_kind"`
	Port     int        `json:"port"`
	Secret   SecretInfo `json:"secret"`
	DNSRisk  bool       `json:"dns_risk"`
}

type EEBundle struct {
	Domain       string `json:"domain"`
	CoreKeyHex   string `json:"core_key_hex"`
	EEHex        string `json:"ee_hex"`
	EEBase64URL  string `json:"ee_base64url"`
	TGLink       string `json:"tg_link"`
	HTTPSLink    string `json:"https_link"`
}

// ParseLink parses a tg://proxy or https://t.me/proxy link.
func ParseLink(raw string) (*ProxyLink, error) {
	cleaned := strings.TrimSpace(raw)
	cleaned = strings.ReplaceAll(cleaned, "&amp;", "&")
	if cleaned == "" {
		return nil, errors.New("empty proxy link")
	}

	u, err := url.Parse(cleaned)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "tg":
		if strings.ToLower(u.Host) != "proxy" {
			return nil, fmt.Errorf("unsupported tg host %q (expected proxy)", u.Host)
		}
	case "https", "http":
		host := strings.ToLower(u.Host)
		if host != "t.me" && host != "telegram.me" {
			return nil, fmt.Errorf("unsupported web proxy host %q", u.Host)
		}
		if strings.Trim(u.Path, "/") != "proxy" {
			return nil, fmt.Errorf("unsupported web proxy path %q", u.Path)
		}
	default:
		return nil, fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}

	q := u.Query()
	host := strings.TrimSpace(q.Get("server"))
	if host == "" {
		return nil, errors.New("missing server parameter")
	}
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")

	portStr := strings.TrimSpace(q.Get("port"))
	if portStr == "" {
		return nil, errors.New("missing port parameter")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}

	secStr := strings.TrimSpace(q.Get("secret"))
	if secStr == "" {
		return nil, errors.New("missing secret parameter")
	}
	secInfo, err := DecodeSecret(secStr)
	if err != nil {
		return nil, err
	}

	hk := ClassifyHost(host)
	return &ProxyLink{
		Raw:      cleaned,
		Scheme:   scheme,
		Host:     host,
		HostKind: hk,
		Port:     port,
		Secret:   *secInfo,
		DNSRisk:  hk == HostDomain,
	}, nil
}

// ClassifyHost determines whether host is an IPv4 address, IPv6 address, or domain name.
func ClassifyHost(host string) HostKind {
	clean := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(host), "]"), "[")
	ip := net.ParseIP(clean)
	if ip == nil {
		return HostDomain
	}
	if ip.To4() != nil {
		return HostIPv4
	}
	return HostIPv6
}

// DecodeSecret decodes a hex or base64url MTProto proxy secret.
func DecodeSecret(raw string) (*SecretInfo, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty secret")
	}

	var data []byte
	var enc SecretEncoding

	if isHexString(s) {
		b, err := hex.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("invalid hex secret: %w", err)
		}
		data = b
		enc = EncodingHex
	} else {
		b, err := decodeBase64Flexible(s)
		if err != nil {
			return nil, fmt.Errorf("secret is neither valid hex nor base64url: %w", err)
		}
		data = b
		enc = EncodingBase64URL
	}

	info := &SecretInfo{
		Raw:        s,
		Encoding:   enc,
		HexFull:    hex.EncodeToString(data),
		Base64Full: base64.RawURLEncoding.EncodeToString(data),
	}

	switch {
	case len(data) == 16:
		info.Kind = KindClassic
		copy(info.CoreKey[:], data)
	case len(data) == 17 && data[0] == 0xdd:
		info.Kind = KindDD
		copy(info.CoreKey[:], data[1:17])
	case len(data) > 17 && data[0] == 0xee:
		info.Kind = KindEE
		copy(info.CoreKey[:], data[1:17])
		sniBytes := data[17:]
		if !isPrintableDomain(sniBytes) {
			return nil, errors.New("ee secret contains invalid SNI bytes")
		}
		info.SNI = string(sniBytes)
	default:
		return nil, fmt.Errorf("unsupported secret format (length=%d bytes)", len(data))
	}

	info.CoreKeyHex = hex.EncodeToString(info.CoreKey[:])
	return info, nil
}

// BuildEESecret constructs a Fake-TLS (ee) secret bundle from a 16-byte key and domain.
func BuildEESecret(coreKey [16]byte, domain string, host string, port int) (EEBundle, error) {
	d := strings.ToLower(strings.TrimSpace(domain))
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	d = strings.TrimSuffix(d, "/")
	if idx := strings.IndexByte(d, '/'); idx != -1 {
		d = d[:idx]
	}
	if d == "" || !strings.Contains(d, ".") || !isPrintableDomain([]byte(d)) {
		return EEBundle{}, fmt.Errorf("invalid ASCII cover domain %q", domain)
	}

	buf := make([]byte, 0, 1+16+len(d))
	buf = append(buf, 0xee)
	buf = append(buf, coreKey[:]...)
	buf = append(buf, []byte(d)...)

	eeHex := hex.EncodeToString(buf)
	eeB64 := base64.RawURLEncoding.EncodeToString(buf)

	var tgLink, httpsLink string
	if host != "" && port > 0 {
		tgLink, httpsLink = FormatLinks(host, port, eeHex)
	}

	return EEBundle{
		Domain:      d,
		CoreKeyHex:  hex.EncodeToString(coreKey[:]),
		EEHex:       eeHex,
		EEBase64URL: eeB64,
		TGLink:      tgLink,
		HTTPSLink:   httpsLink,
	}, nil
}

// FormatLinks builds canonical tg://proxy and https://t.me/proxy URIs.
func FormatLinks(host string, port int, sec string) (string, string) {
	cleanHost := strings.TrimSpace(host)
	if ClassifyHost(cleanHost) == HostIPv6 && !strings.HasPrefix(cleanHost, "[") {
		cleanHost = "[" + cleanHost + "]"
	}
	q := url.Values{}
	q.Set("server", cleanHost)
	q.Set("port", strconv.Itoa(port))
	q.Set("secret", sec)
	encoded := q.Encode()
	return "tg://proxy?" + encoded, "https://t.me/proxy?" + encoded
}

func isHexString(s string) bool {
	if len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func decodeBase64Flexible(s string) ([]byte, error) {
	trimmed := strings.TrimRight(s, "=")
	if b, err := base64.RawURLEncoding.DecodeString(trimmed); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(trimmed)
}

func isPrintableDomain(b []byte) bool {
	if len(b) == 0 || len(b) > 253 {
		return false
	}
	for _, c := range b {
		valid := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '-' || c == '_'
		if !valid {
			return false
		}
	}
	return true
}
