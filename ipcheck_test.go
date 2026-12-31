package ipcheck

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func sampleResidentialReport() Report {
	return Report{
		IP:          "203.0.113.42",
		IPVersion:   4,
		ASN:         "AS64512",
		ASName:      "Example ISP",
		ASNType:     "isp",
		ISP:         "Example Residential Broadband",
		Country:     "Exampleland",
		CountryCode: "EX",
		City:        "Test City",
		Timezone:    TimezoneInfo{Name: "UTC", Offset: "+00:00"},
		Purity: PurityInfo{
			PurityPercent: 98,
			RiskPercent:   2,
			Tier:          "clean",
			Category:      "residential",
			NativeStatus:  "native",
		},
		SchemaRev: 3,
	}
}

func newMockAPIServer(t *testing.T, status int, payload any) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("format") != "json" {
			http.Error(w, "missing format=json", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		switch v := payload.(type) {
		case string:
			_, _ = w.Write([]byte(v))
		default:
			_ = json.NewEncoder(w).Encode(v)
		}
	}))
}

func TestCheckSelfAndIP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rep := sampleResidentialReport()
		if qIP := r.URL.Query().Get("ip"); qIP != "" {
			rep.IP = qIP
			rep.Purity.Category = "datacenter"
			rep.Purity.NativeStatus = "non_native"
			rep.Purity.PurityPercent = 72
			rep.Security.IsDatacenter = true
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rep)
	}))
	defer srv.Close()

	client := NewClient(WithEndpoint(srv.URL), WithTimeout(5*time.Second), WithRDNS(false))

	selfRep, err := client.CheckSelf(context.Background())
	if err != nil {
		t.Fatalf("CheckSelf error: %v", err)
	}
	if selfRep.IP != "203.0.113.42" || selfRep.Grade != "S" || selfRep.AddrScope != "documentation" {
		t.Fatalf("unexpected self report: %+v", selfRep)
	}

	targetRep, err := client.CheckIP(context.Background(), "198.51.100.18")
	if err != nil {
		t.Fatalf("CheckIP error: %v", err)
	}
	if targetRep.IP != "198.51.100.18" || !targetRep.IsDatacenter() || targetRep.Grade != "B" {
		t.Fatalf("unexpected target report: %+v", targetRep)
	}

	if _, err := client.CheckIP(context.Background(), "not-an-ip"); err == nil {
		t.Fatal("expected error for invalid IP")
	}
}

func TestClassifyAddr(t *testing.T) {
	cases := []struct {
		in    string
		valid bool
		scope string
		bogon bool
	}{
		{"8.8.8.8", true, "global", false},
		{"10.0.0.1", true, "private", true},
		{"100.64.0.1", true, "cgnat", true},
		{"127.0.0.1", true, "loopback", true},
		{"169.254.1.1", true, "link_local", true},
		{"192.168.1.1", true, "private", true},
		{"203.0.113.42", true, "documentation", true},
		{"198.18.0.1", true, "benchmark", true},
		{"2001:db8::1", true, "documentation", true},
		{"not-an-ip", false, "invalid", true},
	}
	for _, tc := range cases {
		got := ClassifyAddr(tc.in)
		if got.Valid != tc.valid || got.Scope != tc.scope || got.IsBogon != tc.bogon {
			t.Errorf("ClassifyAddr(%q) = %+v, want valid=%v scope=%s bogon=%v", tc.in, got, tc.valid, tc.scope, tc.bogon)
		}
	}
}

func TestRDNSAndGrade(t *testing.T) {
	if !IsHostingPTR([]string{"ec2-203-0-113-1.compute-1.amazonaws.com"}) {
		t.Fatal("expected AWS PTR to be flagged as hosting")
	}
	if IsHostingPTR([]string{"c-203-0-113-1.hsd1.ca.comcast.net"}) {
		t.Fatal("expected residential PTR not to be flagged as hosting")
	}

	r := sampleResidentialReport()
	if r.ComputeGrade() != "S" {
		t.Fatalf("expected S grade, got %s", r.ComputeGrade())
	}
	r.RDNSHosting = true
	if r.ComputeGrade() != "A" {
		t.Fatalf("expected hosting PTR to downgrade S -> A, got %s", r.ComputeGrade())
	}
	r.IsAbuser = true
	if r.ComputeGrade() != "D" {
		t.Fatalf("expected abuser to get D grade, got %s", r.ComputeGrade())
	}
}

func TestCheckErrorStatus(t *testing.T) {
	srv := newMockAPIServer(t, http.StatusBadGateway, "upstream error")
	defer srv.Close()

	client := NewClient(WithEndpoint(srv.URL), WithRDNS(false))
	if _, err := client.CheckSelf(context.Background()); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("expected HTTP 502 error, got: %v", err)
	}
}

func TestRedactProxyURL(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"http://alice:secret@192.0.2.10:8080", "http://alice:***@192.0.2.10:8080"},
		{"socks5://bob:p%40ss@192.0.2.10:1080", "socks5://bob:***@192.0.2.10:1080"},
		{"192.0.2.10:1080:carol:hunter2", "socks5://carol:***@192.0.2.10:1080"},
		{"socks5://192.0.2.10:1080", "socks5://192.0.2.10:1080"},
		{"ftp://192.0.2.10:21", "<invalid-proxy>"},
	}
	for _, tc := range cases {
		if got := RedactProxyURL(tc.in); got != tc.want {
			t.Errorf("RedactProxyURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func newMockHTTPProxy(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
}

func TestCheckHTTPProxyAndTimings(t *testing.T) {
	target := newMockAPIServer(t, http.StatusOK, sampleResidentialReport())
	defer target.Close()

	proxySrv := newMockHTTPProxy(t)
	defer proxySrv.Close()

	client := NewClient(WithEndpoint(target.URL), WithRDNS(false))
	res, err := client.CheckProxy(context.Background(), proxySrv.URL)
	if err != nil {
		t.Fatalf("CheckProxy HTTP error: %v", err)
	}
	if res.Protocol != "http" || res.Report.IP != "203.0.113.42" || res.Timings.TotalMs < 0 {
		t.Fatalf("unexpected HTTP proxy result: %+v", res)
	}
}

func startMockSOCKS5(t *testing.T, expectUser, expectPass string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockSOCKS5Conn(conn, expectUser, expectPass)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func handleMockSOCKS5Conn(clientConn net.Conn, expectUser, expectPass string) {
	defer func() { _ = clientConn.Close() }()

	hdr := make([]byte, 2)
	if _, err := io.ReadFull(clientConn, hdr); err != nil {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(clientConn, methods); err != nil {
		return
	}
	if expectUser != "" {
		_, _ = clientConn.Write([]byte{socksVersion5, socksAuthUserPass})
		if !verifyMockAuth(clientConn, expectUser, expectPass) {
			return
		}
	} else {
		_, _ = clientConn.Write([]byte{socksVersion5, socksAuthNone})
	}

	targetAddr, ok := readMockSOCKS5Target(clientConn)
	if !ok {
		return
	}
	upstream, err := net.DialTimeout("tcp", targetAddr, 3*time.Second)
	if err != nil {
		_, _ = clientConn.Write([]byte{socksVersion5, 0x05, 0x00, socksAtypIPv4, 0, 0, 0, 0, 0, 0})
		return
	}
	defer func() { _ = upstream.Close() }()

	_, _ = clientConn.Write([]byte{socksVersion5, 0x00, 0x00, socksAtypIPv4, 127, 0, 0, 1, 0, 0})
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(upstream, clientConn)
		close(done)
	}()
	_, _ = io.Copy(clientConn, upstream)
	<-done
}

func verifyMockAuth(conn net.Conn, expectUser, expectPass string) bool {
	authHdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, authHdr); err != nil {
		return false
	}
	userBuf := make([]byte, int(authHdr[1]))
	if _, err := io.ReadFull(conn, userBuf); err != nil {
		return false
	}
	passLen := make([]byte, 1)
	if _, err := io.ReadFull(conn, passLen); err != nil {
		return false
	}
	passBuf := make([]byte, int(passLen[0]))
	if _, err := io.ReadFull(conn, passBuf); err != nil {
		return false
	}
	if string(userBuf) != expectUser || string(passBuf) != expectPass {
		_, _ = conn.Write([]byte{socksUserPassVer, 0x01})
		return false
	}
	_, _ = conn.Write([]byte{socksUserPassVer, 0x00})
	return true
}

func readMockSOCKS5Target(conn net.Conn) (string, bool) {
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, reqHdr); err != nil {
		return "", false
	}
	var addrBytes []byte
	switch reqHdr[3] {
	case socksAtypIPv4:
		addrBytes = make([]byte, net.IPv4len)
	case socksAtypIPv6:
		addrBytes = make([]byte, net.IPv6len)
	case socksAtypDomain:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return "", false
		}
		addrBytes = make([]byte, int(l[0]))
	default:
		return "", false
	}
	if _, err := io.ReadFull(conn, addrBytes); err != nil {
		return "", false
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return "", false
	}
	host := string(addrBytes)
	if reqHdr[3] == socksAtypIPv4 || reqHdr[3] == socksAtypIPv6 {
		host = net.IP(addrBytes).String()
	}
	port := int(portBuf[0])<<8 | int(portBuf[1])
	return net.JoinHostPort(host, strconv.Itoa(port)), true
}

func TestCheckSOCKS5ProxyNoAuthAndAuth(t *testing.T) {
	target := newMockAPIServer(t, http.StatusOK, sampleResidentialReport())
	defer target.Close()

	addrNoAuth, stopNoAuth := startMockSOCKS5(t, "", "")
	defer stopNoAuth()

	client := NewClient(WithEndpoint(target.URL), WithRDNS(false))
	res, err := client.CheckProxy(context.Background(), "socks5://"+addrNoAuth)
	if err != nil {
		t.Fatalf("CheckProxy SOCKS5 no-auth error: %v", err)
	}
	if res.Protocol != "socks5" || res.Report.IP != "203.0.113.42" || res.Timings.TotalMs < 0 {
		t.Fatalf("unexpected SOCKS5 no-auth result: %+v", res)
	}

	addrAuth, stopAuth := startMockSOCKS5(t, "alice", "s3cr3t")
	defer stopAuth()

	resAuth, err := client.CheckProxy(context.Background(), addrAuth+":alice:s3cr3t")
	if err != nil {
		t.Fatalf("CheckProxy SOCKS5 auth error: %v", err)
	}
	if !strings.Contains(resAuth.Proxy, "alice:***@") || strings.Contains(resAuth.Proxy, "s3cr3t") {
		t.Fatalf("proxy password was not redacted: %q", resAuth.Proxy)
	}
	if _, err := client.CheckProxy(context.Background(), addrAuth+":alice:wrong"); err == nil {
		t.Fatal("expected authentication error for wrong password")
	}
}

func TestEvaluateAIAndCheckAI(t *testing.T) {
	ok, st, _ := EvaluateAIResponse("openai", http.StatusUnauthorized, nil, `{"error":{"type":"invalid_request_error"}}`)
	if !ok || st != "ok" {
		t.Fatalf("expected openai 401 ok, got %v %s", ok, st)
	}
	ok, st, _ = EvaluateAIResponse("claude", http.StatusForbidden, nil, `{"error":"unsupported_country"}`)
	if ok || st != "geo_blocked" {
		t.Fatalf("expected claude geo_blocked, got %v %s", ok, st)
	}
	hdr := http.Header{}
	hdr.Set("Cf-Mitigated", "challenge")
	ok, st, _ = EvaluateAIResponse("chatgpt", http.StatusForbidden, hdr, "Just a moment")
	if ok || st != "cf_challenge" {
		t.Fatalf("expected cf_challenge, got %v %s", ok, st)
	}
	ok, st, _ = EvaluateAIResponse("gemini", http.StatusBadRequest, nil, `{"error":{"message":"API_KEY_INVALID"}}`)
	if !ok || st != "ok" {
		t.Fatalf("expected gemini API_KEY_INVALID ok, got %v %s", ok, st)
	}
	ok, st, _ = EvaluateAIResponse("grok", http.StatusTooManyRequests, nil, "")
	if ok || st != "rate_limited" {
		t.Fatalf("expected rate_limited, got %v %s", ok, st)
	}

	mockAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openai":
			w.WriteHeader(http.StatusUnauthorized)
		case "/claude":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("not available in your country"))
		}
	}))
	defer mockAI.Close()

	client := NewClient(WithRDNS(false))
	client.aiServices = map[string]AIService{
		"openai": {Key: "openai", Label: "OpenAI", URL: mockAI.URL + "/openai"},
		"claude": {Key: "claude", Label: "Claude", URL: mockAI.URL + "/claude"},
	}
	results, err := client.CheckAI(context.Background(), "", []string{"openai", "claude"})
	if err != nil {
		t.Fatalf("CheckAI error: %v", err)
	}
	if len(results) != 2 || !results[0].OK || results[1].Status != "geo_blocked" {
		t.Fatalf("unexpected CheckAI results: %+v", results)
	}
}

func TestCheckBatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rep := sampleResidentialReport()
		if qIP := r.URL.Query().Get("ip"); qIP == "198.51.100.18" {
			rep.IP = qIP
			rep.Purity.Category = "datacenter"
			rep.Purity.NativeStatus = "non_native"
			rep.Purity.PurityPercent = 65
			rep.Security.IsDatacenter = true
		} else if qIP != "" {
			rep.IP = qIP
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rep)
	}))
	defer srv.Close()

	addrNoAuth, stopNoAuth := startMockSOCKS5(t, "", "")
	defer stopNoAuth()

	inputs, err := ParseBatchInputs(strings.NewReader("# comment\n\nsocks5://" + addrNoAuth + "\n203.0.113.42\n198.51.100.18\nsocks5://127.0.0.1:1\n"))
	if err != nil {
		t.Fatalf("ParseBatchInputs error: %v", err)
	}
	if len(inputs) != 4 {
		t.Fatalf("expected 4 inputs, got %d", len(inputs))
	}

	client := NewClient(WithEndpoint(srv.URL), WithTimeout(1*time.Second), WithRDNS(false))
	items, summary := client.CheckBatch(context.Background(), inputs, BatchOptions{
		Concurrency:     2,
		OnlyAlive:       true,
		OnlyResidential: true,
		SortByLatency:   true,
	})
	if summary.Total != 4 || summary.Alive != 3 || summary.Failed != 1 || summary.Residential != 2 || summary.Datacenter != 1 {
		t.Fatalf("unexpected batch summary: %+v", summary)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 residential alive items, got %d", len(items))
	}
}

func TestScanLocalProxies(t *testing.T) {
	target := newMockAPIServer(t, http.StatusOK, sampleResidentialReport())
	defer target.Close()

	addr, stop := startMockSOCKS5(t, "", "")
	defer stop()
	_, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)

	client := NewClient(WithEndpoint(target.URL), WithTimeout(2*time.Second), WithRDNS(false))
	rep, err := client.ScanLocalProxies(context.Background(), "127.0.0.1", []LocalPortSpec{
		{Port: port, Protocol: "socks5", App: "Mock SOCKS5"},
	})
	if err != nil {
		t.Fatalf("ScanLocalProxies error: %v", err)
	}
	if len(rep.Proxies) != 1 || !rep.Proxies[0].OK || !rep.Proxies[0].LeakedDirectIP {
		t.Fatalf("unexpected scan report: %+v", rep)
	}
}

func TestReportNilHelpers(t *testing.T) {
	var r *Report
	if r.IsResidential() || r.IsDatacenter() || r.IsNative() || r.HasRiskFlags() || r.ComputeGrade() != "" {
		t.Fatal("expected safe zero values on nil Report")
	}
}
