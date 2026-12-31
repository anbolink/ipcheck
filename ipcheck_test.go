package ipcheck

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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
			rep.Security.IsDatacenter = true
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rep)
	}))
	defer srv.Close()

	client := NewClient(WithEndpoint(srv.URL), WithTimeout(5*time.Second))

	selfRep, err := client.CheckSelf(context.Background())
	if err != nil {
		t.Fatalf("CheckSelf error: %v", err)
	}
	if selfRep.IP != "203.0.113.42" || !selfRep.IsResidential() || !selfRep.IsNative() || selfRep.IsDatacenter() || selfRep.HasRiskFlags() {
		t.Fatalf("unexpected self report: %+v", selfRep)
	}

	targetRep, err := client.CheckIP(context.Background(), "198.51.100.18")
	if err != nil {
		t.Fatalf("CheckIP error: %v", err)
	}
	if targetRep.IP != "198.51.100.18" || !targetRep.IsDatacenter() || targetRep.IsResidential() {
		t.Fatalf("unexpected target report: %+v", targetRep)
	}

	if _, err := client.CheckIP(context.Background(), "not-an-ip"); err == nil {
		t.Fatal("expected error for invalid IP")
	}
}

func TestCheckErrorStatus(t *testing.T) {
	srv := newMockAPIServer(t, http.StatusBadGateway, "upstream error")
	defer srv.Close()

	client := NewClient(WithEndpoint(srv.URL))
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

func TestCheckHTTPProxy(t *testing.T) {
	target := newMockAPIServer(t, http.StatusOK, sampleResidentialReport())
	defer target.Close()

	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	defer proxySrv.Close()

	client := NewClient(WithEndpoint(target.URL))
	res, err := client.CheckProxy(context.Background(), proxySrv.URL)
	if err != nil {
		t.Fatalf("CheckProxy HTTP error: %v", err)
	}
	if res.Protocol != "http" || res.Report.IP != "203.0.113.42" {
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
		authHdr := make([]byte, 2)
		if _, err := io.ReadFull(clientConn, authHdr); err != nil {
			return
		}
		userBuf := make([]byte, int(authHdr[1]))
		if _, err := io.ReadFull(clientConn, userBuf); err != nil {
			return
		}
		passLen := make([]byte, 1)
		if _, err := io.ReadFull(clientConn, passLen); err != nil {
			return
		}
		passBuf := make([]byte, int(passLen[0]))
		if _, err := io.ReadFull(clientConn, passBuf); err != nil {
			return
		}
		if string(userBuf) != expectUser || string(passBuf) != expectPass {
			_, _ = clientConn.Write([]byte{socksUserPassVer, 0x01})
			return
		}
		_, _ = clientConn.Write([]byte{socksUserPassVer, 0x00})
	} else {
		_, _ = clientConn.Write([]byte{socksVersion5, socksAuthNone})
	}

	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(clientConn, reqHdr); err != nil {
		return
	}
	var addrBytes []byte
	switch reqHdr[3] {
	case socksAtypIPv4:
		addrBytes = make([]byte, net.IPv4len)
	case socksAtypIPv6:
		addrBytes = make([]byte, net.IPv6len)
	case socksAtypDomain:
		l := make([]byte, 1)
		if _, err := io.ReadFull(clientConn, l); err != nil {
			return
		}
		addrBytes = make([]byte, int(l[0]))
	default:
		return
	}
	if _, err := io.ReadFull(clientConn, addrBytes); err != nil {
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(clientConn, portBuf); err != nil {
		return
	}
	host := string(addrBytes)
	if reqHdr[3] == socksAtypIPv4 || reqHdr[3] == socksAtypIPv6 {
		host = net.IP(addrBytes).String()
	}
	port := int(portBuf[0])<<8 | int(portBuf[1])
	targetAddr := net.JoinHostPort(host, itoa(port))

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

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits [6]byte
	i := len(digits)
	for n > 0 {
		i--
		digits[i] = byte('0' + n%10)
		n /= 10
	}
	return string(digits[i:])
}

func TestCheckSOCKS5ProxyNoAuthAndAuth(t *testing.T) {
	target := newMockAPIServer(t, http.StatusOK, sampleResidentialReport())
	defer target.Close()

	addrNoAuth, stopNoAuth := startMockSOCKS5(t, "", "")
	defer stopNoAuth()

	client := NewClient(WithEndpoint(target.URL))
	res, err := client.CheckProxy(context.Background(), "socks5://"+addrNoAuth)
	if err != nil {
		t.Fatalf("CheckProxy SOCKS5 no-auth error: %v", err)
	}
	if res.Protocol != "socks5" || res.Report.IP != "203.0.113.42" {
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
	if resAuth.Report.IP != "203.0.113.42" {
		t.Fatalf("unexpected SOCKS5 auth IP: %s", resAuth.Report.IP)
	}

	if _, err := client.CheckProxy(context.Background(), addrAuth+":alice:wrong"); err == nil {
		t.Fatal("expected authentication error for wrong password")
	}
}

func TestReportNilHelpers(t *testing.T) {
	var r *Report
	if r.IsResidential() || r.IsDatacenter() || r.IsNative() || r.HasRiskFlags() {
		t.Fatal("expected all helpers to return false on nil Report")
	}
}
