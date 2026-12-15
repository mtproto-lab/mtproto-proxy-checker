package globalping

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

type ProbeResult struct {
	City    string  `json:"city"`
	Network string  `json:"network"`
	Status  string  `json:"status"`
	AvgMs   float64 `json:"avg_ms,omitempty"`
}

type Measurement struct {
	Note    string        `json:"note"`
	Results []ProbeResult `json:"results"`
}

var defaultAPIBase = "https://api.globalping.io/v1"

// CheckRUReachability runs an L4 TCP ping check from Russian residential/eyeball probes.
// Only host and port are sent to Globalping; secrets never leave the local machine.
func CheckRUReachability(ctx context.Context, host string, port int) (Measurement, error) {
	out := Measurement{
		Note: "L4 TCP reachability only (not Fake-TLS validation)",
	}
	client := &http.Client{Timeout: 8 * time.Second}

	payload := map[string]any{
		"type":   "ping",
		"target": host,
		"limit":  3,
		"locations": []map[string]any{
			{"country": "RU", "city": "Moscow", "tags": []string{"eyeball-network"}},
			{"country": "RU", "city": "Saint Petersburg", "tags": []string{"eyeball-network"}},
			{"country": "RU", "tags": []string{"eyeball-network"}},
		},
		"measurementOptions": map[string]any{
			"protocol": "TCP",
			"port":     port,
			"packets":  2,
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return out, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, defaultAPIBase+"/measurements", bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return out, fmt.Errorf("globalping returned HTTP %d", resp.StatusCode)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil || created.ID == "" {
		return out, fmt.Errorf("failed to parse globalping measurement id")
	}

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return out, ctx.Err()
		case <-time.After(700 * time.Millisecond):
		}

		pollReq, err := http.NewRequestWithContext(ctx, http.MethodGet, defaultAPIBase+"/measurements/"+created.ID, nil)
		if err != nil {
			return out, err
		}
		pollResp, err := client.Do(pollReq)
		if err != nil {
			return out, err
		}
		var state struct {
			Status  string `json:"status"`
			Results []struct {
				Probe struct {
					City    string `json:"city"`
					Network string `json:"network"`
				} `json:"probe"`
				Result struct {
					Status string `json:"status"`
					Stats  struct {
						Avg float64 `json:"avg"`
					} `json:"stats"`
				} `json:"result"`
			} `json:"results"`
		}
		dErr := json.NewDecoder(pollResp.Body).Decode(&state)
		pollResp.Body.Close()
		if dErr != nil {
			return out, dErr
		}
		if state.Status == "finished" {
			for _, r := range state.Results {
				out.Results = append(out.Results, ProbeResult{
					City:    r.Probe.City,
					Network: r.Probe.Network,
					Status:  r.Result.Status,
					AvgMs:   r.Result.Stats.Avg,
				})
			}
			return out, nil
		}
	}
	return out, fmt.Errorf("globalping measurement %s timed out", created.ID)
}
