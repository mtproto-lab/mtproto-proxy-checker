package globalping

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckRUReachabilityNeverSendsSecrets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			raw, _ := io.ReadAll(r.Body)
			if strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "ee") {
				t.Errorf("unexpected secret-like payload sent to Globalping: %s", string(raw))
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "meas-1"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "finished",
			"results": []map[string]any{
				{
					"probe":  map[string]any{"city": "Moscow", "network": "SampleNet"},
					"result": map[string]any{"status": "finished", "stats": map[string]any{"avg": 42.5}},
				},
			},
		})
	}))
	defer srv.Close()

	old := defaultAPIBase
	defaultAPIBase = srv.URL
	defer func() { defaultAPIBase = old }()

	res, err := CheckRUReachability(context.Background(), "198.51.100.42", 443)
	if err != nil {
		t.Fatalf("CheckRUReachability failed: %v", err)
	}
	if len(res.Results) != 1 || res.Results[0].AvgMs != 42.5 {
		t.Fatalf("unexpected results: %+v", res)
	}
}
