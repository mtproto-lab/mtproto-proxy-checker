package dnsdiag

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"time"
)

type Report struct {
	Host        string        `json:"host"`
	SystemIPs   []string      `json:"system_ips,omitempty"`
	SystemRTT   time.Duration `json:"system_rtt_ns,omitempty"`
	SystemError string        `json:"system_error,omitempty"`
	DoHIPs      []string      `json:"doh_ips,omitempty"`
	DoHError    string        `json:"doh_error,omitempty"`
	Mismatch    bool          `json:"dns_mismatch"`
}

var defaultDoHEndpoint = "https://dns.google/resolve"

func Resolve(ctx context.Context, host string, checkDoH bool) Report {
	rep := Report{Host: host}

	start := time.Now()
	ips, err := (&net.Resolver{}).LookupIP(ctx, "ip", host)
	rep.SystemRTT = time.Since(start)
	if err != nil {
		rep.SystemError = err.Error()
	} else {
		rep.SystemIPs = uniqueSortedIPs(ips)
	}

	if checkDoH {
		dohIPs, derr := queryDoH(ctx, defaultDoHEndpoint, host)
		if derr != nil {
			rep.DoHError = derr.Error()
		} else {
			rep.DoHIPs = dohIPs
			if len(rep.SystemIPs) > 0 && len(dohIPs) > 0 && !intersects(rep.SystemIPs, dohIPs) {
				rep.Mismatch = true
			}
		}
	}
	return rep
}

type dohResponse struct {
	Answer []struct {
		Type int    `json:"type"`
		Data string `json:"data"`
	} `json:"Answer"`
}

func queryDoH(ctx context.Context, endpoint, host string) ([]string, error) {
	client := &http.Client{Timeout: 4 * time.Second}
	var collected []string
	for _, rtype := range []string{"A", "AAAA"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s?name=%s&type=%s", endpoint, host, rtype), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/dns-json")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		var parsed dohResponse
		decErr := json.NewDecoder(resp.Body).Decode(&parsed)
		resp.Body.Close()
		if decErr != nil {
			return nil, decErr
		}
		for _, ans := range parsed.Answer {
			if (ans.Type == 1 || ans.Type == 28) && net.ParseIP(ans.Data) != nil {
				collected = append(collected, ans.Data)
			}
		}
	}
	sort.Strings(collected)
	return uniqueStrings(collected), nil
}

func uniqueSortedIPs(ips []net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	sort.Strings(out)
	return uniqueStrings(out)
}

func uniqueStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := []string{in[0]}
	for _, s := range in[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}

func intersects(a, b []string) bool {
	set := make(map[string]struct{}, len(a))
	for _, x := range a {
		set[x] = struct{}{}
	}
	for _, y := range b {
		if _, ok := set[y]; ok {
			return true
		}
	}
	return false
}
