package dnsdiag

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestQueryDoHAndMismatchDetection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rtype := r.URL.Query().Get("type")
		if rtype == "A" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Answer": []map[string]any{{"type": 1, "data": "198.51.100.10"}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Answer": []any{}})
	}))
	defer srv.Close()

	old := defaultDoHEndpoint
	defaultDoHEndpoint = srv.URL
	defer func() { defaultDoHEndpoint = old }()

	ips, err := queryDoH(context.Background(), srv.URL, "example.com")
	if err != nil {
		t.Fatalf("queryDoH failed: %v", err)
	}
	if len(ips) != 1 || ips[0] != "198.51.100.10" {
		t.Fatalf("unexpected DoH IPs: %v", ips)
	}
	if intersects([]string{"127.0.0.1"}, ips) {
		t.Fatalf("expected disjoint IP sets")
	}
}
