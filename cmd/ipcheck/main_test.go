package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/anbolink/ipcheck"
)

func TestCLIVersionAndBogon(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"-version"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), ipcheck.Version) {
		t.Fatalf("unexpected -version result: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"-bogon", "-format", "json", "203.0.113.42"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "RFC 5737") {
		t.Fatalf("unexpected -bogon result: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestCLIBatchJSONLAndCSV(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rep := ipcheck.Report{
			IP:          r.URL.Query().Get("ip"),
			ASN:         "AS64512",
			ISP:         "Example ISP",
			CountryCode: "EX",
			Purity: ipcheck.PurityInfo{
				PurityPercent: 95,
				RiskPercent:   5,
				Tier:          "clean",
				Category:      "residential",
				NativeStatus:  "native",
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rep)
	}))
	defer srv.Close()

	input := "203.0.113.42\n198.51.100.18\n"
	var out, errBuf bytes.Buffer
	code := run([]string{"-f", "-", "-no-rdns", "-format", "jsonl", "-endpoint", srv.URL}, strings.NewReader(input), &out, &errBuf)
	if code != 0 || len(strings.Split(strings.TrimSpace(out.String()), "\n")) != 2 {
		t.Fatalf("unexpected jsonl batch output: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"-f", "-", "-no-rdns", "-format", "csv", "-endpoint", srv.URL}, strings.NewReader(input), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "input,kind,ok") || !strings.Contains(out.String(), "203.0.113.42") {
		t.Fatalf("unexpected csv batch output: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestCLIGateExitCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rep := ipcheck.Report{
			IP: "198.51.100.18",
			Purity: ipcheck.PurityInfo{
				PurityPercent: 60,
				RiskPercent:   40,
				Tier:          "fair",
				Category:      "datacenter",
				NativeStatus:  "non_native",
			},
			Security: ipcheck.SecurityInfo{IsDatacenter: true},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rep)
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	code := run([]string{"-ip", "198.51.100.18", "-no-rdns", "-require-residential", "-min-purity", "90", "-endpoint", srv.URL}, strings.NewReader(""), &out, &errBuf)
	if code != exitGateFailed || !strings.Contains(errBuf.String(), "gate failed") {
		t.Fatalf("expected gate exit code 3, got code=%d err=%q", code, errBuf.String())
	}
}
