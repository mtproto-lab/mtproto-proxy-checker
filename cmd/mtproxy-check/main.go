package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mtproto-lab/mtproto-proxy-checker/pkg/dnsdiag"
	"github.com/mtproto-lab/mtproto-proxy-checker/pkg/faketls"
	"github.com/mtproto-lab/mtproto-proxy-checker/pkg/globalping"
	"github.com/mtproto-lab/mtproto-proxy-checker/pkg/mtproto"
	"github.com/mtproto-lab/mtproto-proxy-checker/pkg/secret"
)

var version = "dev"

type CheckResult struct {
	Input        string                  `json:"input"`
	Alive        bool                    `json:"alive"`
	Host         string                  `json:"host,omitempty"`
	Port         int                     `json:"port,omitempty"`
	HostKind     secret.HostKind         `json:"host_kind,omitempty"`
	DNSRisk      bool                    `json:"dns_risk"`
	SecretKind   secret.SecretKind       `json:"secret_kind,omitempty"`
	Encoding     secret.SecretEncoding   `json:"encoding,omitempty"`
	SNI          string                  `json:"sni,omitempty"`
	DNSReport    *dnsdiag.Report         `json:"dns_report,omitempty"`
	TCPRTTMs     float64                 `json:"tcp_rtt_ms,omitempty"`
	FakeTLSRTTMs float64                 `json:"faketls_rtt_ms,omitempty"`
	RelayRTTMs   float64                 `json:"relay_rtt_ms,omitempty"`
	TotalRTTMs   float64                 `json:"total_rtt_ms,omitempty"`
	RUReach      *globalping.Measurement `json:"ru_reachability,omitempty"`
	Error        string                  `json:"error,omitempty"`
}

func main() {
	var (
		filePath    = flag.String("file", "", "Path to file with tg://proxy or t.me/proxy links (one per line)")
		timeout     = flag.Duration("timeout", 5*time.Second, "Per-proxy dial and handshake timeout")
		relay       = flag.Bool("relay", true, "Verify end-to-end Telegram DC relay via obfuscated2 req_pq_multi")
		checkDoH    = flag.Bool("check-doh", false, "Compare system DNS against DoH when server= is a domain")
		fromRU      = flag.Bool("from-ru", false, "Check L4 TCP reachability from RU probes via Globalping (host:port only)")
		concurrency = flag.Int("concurrency", 8, "Max concurrent checks in batch mode")
		liveOnly    = flag.Bool("live-only", false, "Print only alive proxies (sorted by total RTT)")
		jsonOut     = flag.Bool("json", false, "Output results as JSON")
		noHints     = flag.Bool("no-hints", false, "Suppress diagnostic failure hint")
		showVer     = flag.Bool("version", false, "Print version and exit")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: mtproxy-check [flags] <tg://proxy?... | https://t.me/proxy?...>\n")
		fmt.Fprintf(os.Stderr, "       mtproxy-check [flags] --file list.txt\n\nFlags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *showVer {
		fmt.Printf("mtproxy-check %s\n", version)
		return
	}

	links, err := collectInputs(*filePath, flag.Args(), os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}
	if len(links) == 0 {
		flag.Usage()
		os.Exit(2)
	}

	workers := *concurrency
	if workers < 1 {
		workers = 1
	}
	if workers > len(links) {
		workers = len(links)
	}

	results := runBatch(links, workers, *timeout, *relay, *checkDoH, *fromRU)

	if *liveOnly {
		filtered := results[:0]
		for _, r := range results {
			if r.Alive {
				filtered = append(filtered, r)
			}
		}
		results = filtered
	}
	sortResults(results)

	aliveCount := 0
	for _, r := range results {
		if r.Alive {
			aliveCount++
		}
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(results)
	} else {
		for i, r := range results {
			if i > 0 {
				fmt.Println()
			}
			printHuman(r)
		}
		if aliveCount == 0 && !*noHints && os.Getenv("NO_HINTS") != "1" && isTTY(os.Stdout) {
			fmt.Println("\nDiagnostic note: public nodes frequently time out or throttle. Analysis: https://titanproxy.tech/docs/github-mtproto-lists-diagnostics | 30-min clean ee/BBR trial: https://t.me/TitanTGProxy_bot?start=seed_gh_chk_fail")
		}
	}

	if aliveCount == 0 {
		os.Exit(1)
	}
}

func collectInputs(filePath string, args []string, stdin io.Reader) ([]string, error) {
	var rawLines []string
	switch {
	case filePath != "":
		f, err := os.Open(filePath)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		rawLines = scanLines(f)
	case len(args) > 0:
		rawLines = append(rawLines, args...)
	default:
		if !isTTY(os.Stdin) {
			rawLines = scanLines(stdin)
		}
	}

	seen := make(map[string]struct{}, len(rawLines))
	out := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out, nil
}

func scanLines(r io.Reader) []string {
	var lines []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	return lines
}

func runBatch(links []string, workers int, timeout time.Duration, relay, checkDoH, fromRU bool) []CheckResult {
	results := make([]CheckResult, len(links))
	jobs := make(chan int, len(links))
	for i := range links {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				results[idx] = checkSingle(links[idx], timeout, relay, checkDoH, fromRU)
			}
		}()
	}
	wg.Wait()
	return results
}

func checkSingle(raw string, timeout time.Duration, relay, checkDoH, fromRU bool) CheckResult {
	res := CheckResult{Input: raw}
	parsed, err := secret.ParseLink(raw)
	if err != nil {
		res.Error = err.Error()
		return res
	}

	res.Host = parsed.Host
	res.Port = parsed.Port
	res.HostKind = parsed.HostKind
	res.DNSRisk = parsed.DNSRisk
	res.SecretKind = parsed.Secret.Kind
	res.Encoding = parsed.Secret.Encoding
	res.SNI = parsed.Secret.SNI

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	dialHost := parsed.Host
	if parsed.HostKind == secret.HostDomain {
		rep := dnsdiag.Resolve(ctx, parsed.Host, checkDoH)
		res.DNSReport = &rep
		if rep.SystemError != "" {
			res.Error = "DNS resolution failed: " + rep.SystemError
			return res
		}
		if len(rep.SystemIPs) > 0 {
			dialHost = rep.SystemIPs[0]
		}
	}

	if fromRU {
		ruCtx, ruCancel := context.WithTimeout(context.Background(), 12*time.Second)
		meas, ruErr := globalping.CheckRUReachability(ruCtx, parsed.Host, parsed.Port)
		ruCancel()
		if ruErr == nil {
			res.RUReach = &meas
		}
	}

	addr := net.JoinHostPort(dialHost, strconv.Itoa(parsed.Port))
	t0 := time.Now()
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		res.Error = fmt.Sprintf("TCP dial failed: %v", err)
		return res
	}
	defer conn.Close()
	tcpRTT := time.Since(t0)
	res.TCPRTTMs = ms(tcpRTT)

	var rw io.ReadWriter = conn
	var fakeRTT time.Duration

	if parsed.Secret.Kind == secret.KindEE {
		tlsConn, rtt, herr := faketls.Handshake(ctx, conn, parsed.Secret.CoreKey, parsed.Secret.SNI, time.Now())
		if herr != nil {
			res.Error = herr.Error()
			return res
		}
		fakeRTT = rtt
		res.FakeTLSRTTMs = ms(rtt)
		rw = tlsConn
	}

	if relay {
		relayRTT, rerr := mtproto.ProbeRelay(ctx, rw, parsed.Secret.CoreKey, 2)
		if rerr != nil {
			res.Error = rerr.Error()
			return res
		}
		res.RelayRTTMs = ms(relayRTT)
		res.TotalRTTMs = ms(tcpRTT + fakeRTT + relayRTT)
	} else {
		res.TotalRTTMs = ms(tcpRTT + fakeRTT)
	}

	res.Alive = true
	return res
}

func sortResults(results []CheckResult) {
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Alive != results[j].Alive {
			return results[i].Alive
		}
		return results[i].TotalRTTMs < results[j].TotalRTTMs
	})
}

func printHuman(r CheckResult) {
	status := "FAIL"
	if r.Alive {
		status = "OK"
	}
	fmt.Printf("[%s] %s:%d\n", status, r.Host, r.Port)
	if r.Host == "" {
		fmt.Printf("  Error       : %s\n", r.Error)
		return
	}
	sni := r.SNI
	if sni == "" {
		sni = "-"
	}
	dnsRisk := "low (bare IP)"
	if r.DNSRisk {
		dnsRisk = "WARN (domain in server=)"
	}
	fmt.Printf("  Secret      : %s (%s)  SNI: %s\n", r.SecretKind, r.Encoding, sni)
	fmt.Printf("  Host        : %s (%s)  DNS risk: %s\n", r.Host, r.HostKind, dnsRisk)
	if r.DNSReport != nil {
		fmt.Printf("  DNS         : %s (%.1f ms)", strings.Join(r.DNSReport.SystemIPs, ","), ms(r.DNSReport.SystemRTT))
		if r.DNSReport.Mismatch {
			fmt.Printf("  [DoH MISMATCH: %s]", strings.Join(r.DNSReport.DoHIPs, ","))
		}
		fmt.Println()
	}
	if r.TCPRTTMs > 0 {
		fmt.Printf("  Latency     : TCP %.1f ms", r.TCPRTTMs)
		if r.FakeTLSRTTMs > 0 {
			fmt.Printf(" | Fake-TLS %.1f ms", r.FakeTLSRTTMs)
		}
		if r.RelayRTTMs > 0 {
			fmt.Printf(" | MTProto DC %.1f ms", r.RelayRTTMs)
		}
		fmt.Printf(" | Total %.1f ms\n", r.TotalRTTMs)
	}
	if r.RUReach != nil && len(r.RUReach.Results) > 0 {
		fmt.Printf("  RU L4 Probe : %s\n", r.RUReach.Note)
		for _, p := range r.RUReach.Results {
			fmt.Printf("    - %s (%s): %s (%.1f ms)\n", p.City, p.Network, p.Status, p.AvgMs)
		}
	}
	if r.Error != "" {
		fmt.Printf("  Error       : %s\n", r.Error)
	}
}

func ms(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000.0
}

func isTTY(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}
