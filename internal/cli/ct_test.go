package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HarnageaGabriel/scadenza/internal/clock"
	"github.com/HarnageaGabriel/scadenza/internal/ct"
	"github.com/HarnageaGabriel/scadenza/internal/httpx"
	"github.com/HarnageaGabriel/scadenza/internal/tlsprobe"
)

const (
	certSpotterOne = `[{"id":"1","cert_sha256":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","dns_names":["www.example.com","example.com","api.example.com","mail.example.com"],"issuer":{"friendly_name":"Example CA","name":"CN=Example Root"},"not_before":"2026-01-01T00:00:00Z","not_after":"2026-04-02T00:00:00Z","revoked":false}]`
	crtSHOne       = `[{"issuer_ca_id":10,"issuer_name":"Example crt.sh CA","common_name":"example.com","name_value":"example.com\nwww.example.com","id":2,"entry_timestamp":"2026-01-01T00:00:00","not_before":"2026-01-01T00:00:00","not_after":"2026-05-01T00:00:00","serial_number":"ABC","result_count":1}]`
)

func TestCTGoldenFormats(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		if request.URL.Query().Get("after") != "" {
			_, _ = writer.Write([]byte("[]"))
			return
		}
		_, _ = writer.Write([]byte(certSpotterOne))
	}))
	defer server.Close()
	dependencies := testCTDependencies(server.URL, server.URL)
	for _, format := range []string{"table", "json", "csv"} {
		t.Run(format, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := execute(context.Background(), []string{"ct", "Example.COM", "--source", "certspotter", "--format", format}, &stdout, &stderr, dependencies)
			if code != ExitOK {
				t.Fatalf("exit = %d; stderr=%s", code, stderr.String())
			}
			want, err := os.ReadFile(filepath.Join("..", "..", "testdata", "golden", "ct."+format+".golden"))
			if err != nil {
				t.Fatal(err)
			}
			if normalizeLines(stdout.String()) != normalizeLines(string(want)) {
				t.Fatalf("output mismatch\nwant:\n%s\ngot:\n%s", want, stdout.String())
			}
		})
	}
}

func TestCTFallbackAndFailures(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/cert":
			writer.WriteHeader(http.StatusTooManyRequests)
			_, _ = writer.Write([]byte(`{"error":"rate_limited"}`))
		case "/crt":
			_, _ = writer.Write([]byte(crtSHOne))
		default:
			writer.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer server.Close()
	var stdout, stderr bytes.Buffer
	code := execute(context.Background(), []string{"ct", "example.com", "--format", "json"}, &stdout, &stderr, testCTDependencies(server.URL+"/cert", server.URL+"/crt"))
	if code != ExitOK || !strings.Contains(stderr.String(), "SCD-0003") || !strings.Contains(stderr.String(), "SCD-0007") || !strings.Contains(stdout.String(), `"source":"crtsh"`) {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code = execute(context.Background(), []string{"ct", "example.com"}, &stdout, &stderr, testCTDependencies(server.URL+"/fail", server.URL+"/fail"))
	if code != ExitSourceUnavailable || !strings.Contains(stderr.String(), "SCD-0002") {
		t.Fatalf("exit=%d stderr=%s", code, stderr.String())
	}
}

func TestCTRateLimitHint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/cert":
			writer.WriteHeader(http.StatusTooManyRequests)
			_, _ = writer.Write([]byte(`{"error":"rate_limited"}`))
		case "/crt":
			_, _ = writer.Write([]byte(crtSHOne))
		}
	}))
	defer server.Close()
	t.Setenv("SCADENZA_CERTSPOTTER_KEY", "")
	var stdout, stderr bytes.Buffer
	code := execute(context.Background(), []string{"ct", "example.com", "--format", "json"}, &stdout, &stderr, testCTDependencies(server.URL+"/cert", server.URL+"/crt"))
	if code != ExitOK {
		t.Fatalf("exit=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "hint: set SCADENZA_CERTSPOTTER_KEY or retry later") || !strings.Contains(stderr.String(), "renewal mode may show as unknown") {
		t.Fatalf("stderr missing the rate limit hint: %s", stderr.String())
	}
	if strings.Contains(stdout.String(), "hint:") {
		t.Fatalf("stdout carries the hint: %s", stdout.String())
	}
	t.Setenv("SCADENZA_CERTSPOTTER_KEY", "test-key-value")
	stdout.Reset()
	stderr.Reset()
	code = execute(context.Background(), []string{"ct", "example.com", "--format", "json"}, &stdout, &stderr, testCTDependencies(server.URL+"/cert", server.URL+"/crt"))
	if code != ExitOK || !strings.Contains(stderr.String(), "renewal mode may show as unknown") || strings.Contains(stderr.String(), "set SCADENZA_CERTSPOTTER_KEY") || strings.Contains(stderr.String(), "test-key-value") {
		t.Fatalf("key-set hint wrong: exit=%d stderr=%s", code, stderr.String())
	}
	var hintOutput bytes.Buffer
	hinted := false
	emitCertSpotterRateLimitHint(&hintOutput, "SCD-0003", "crtsh", &hinted)
	emitCertSpotterRateLimitHint(&hintOutput, "SCD-0002", "certspotter", &hinted)
	if hintOutput.Len() != 0 || hinted {
		t.Fatalf("hint must only fire for a certspotter rate limit: %q", hintOutput.String())
	}
	emitCertSpotterRateLimitHint(&hintOutput, "SCD-0003", "certspotter", &hinted)
	emitCertSpotterRateLimitHint(&hintOutput, "SCD-0003", "certspotter", &hinted)
	if strings.Count(hintOutput.String(), "hint:") != 1 {
		t.Fatalf("hint must print once per run: %q", hintOutput.String())
	}
}

func TestCTValidation(t *testing.T) {
	for _, args := range [][]string{{"ct", "https://example.com"}, {"ct", "example.com", "--format", "xml"}, {"ct", "example.com", "--source", "unknown"}, {"ct", "example.com", "--max-results", "0"}} {
		var stdout, stderr bytes.Buffer
		if code := execute(context.Background(), args, &stdout, &stderr, testCTDependencies("x", "x")); code != ExitUsageError || !strings.Contains(stderr.String(), "SCD-0001") {
			t.Fatalf("args=%v code=%d stderr=%s", args, code, stderr.String())
		}
	}
}

func TestCTShallowSourceWarnsOnce(t *testing.T) {
	source := &fakeCTSource{name: "crtsh", certificates: []ct.Certificate{ctRecord("example.com")}, shallow: true}
	dependencies := ctDependencies{
		clock:   clock.Fixed{Time: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)},
		sources: map[string]ct.Source{"crtsh": source},
	}
	var stdout, stderr bytes.Buffer
	code := execute(context.Background(), []string{"ct", "example.com", "--source", "crtsh", "--format", "json"}, &stdout, &stderr, dependencies)
	if code != ExitOK {
		t.Fatalf("exit = %d; stderr=%s", code, stderr.String())
	}
	if strings.Count(stderr.String(), "SCD-0037") != 1 {
		t.Fatalf("stderr reported SCD-0037 %d times: %s", strings.Count(stderr.String(), "SCD-0037"), stderr.String())
	}
	if !strings.Contains(stdout.String(), `"code":"SCD-0037"`) {
		t.Fatalf("the document does not carry SCD-0037: %s", stdout.String())
	}
}

func testCTDependencies(certURL, crtURL string) ctDependencies {
	client := func() *httpx.Client {
		return &httpx.Client{HTTP: http.DefaultClient, UserAgent: "test", MaxAttempts: 1, Sleep: func(context.Context, time.Duration) error { return nil }}
	}
	return ctDependencies{clock: clock.Fixed{Time: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)}, sources: map[string]ct.Source{"certspotter": &ct.CertSpotter{Client: client(), URL: certURL}, "crtsh": &ct.CrtSH{Client: client(), URL: crtURL}}}
}
func normalizeLines(value string) string { return strings.ReplaceAll(value, "\r\n", "\n") }

func TestExitCodeClassification(t *testing.T) {
	if got := exitCode(errors.New("plain")); got != ExitInternalError {
		t.Fatalf("untyped error exit = %d", got)
	}
	if got := exitCode(fmt.Errorf("wrapped: %w", &commandError{code: ExitUsageError})); got != ExitUsageError {
		t.Fatalf("typed error exit = %d", got)
	}
	for _, args := range [][]string{{"ct"}, {"ct", "a", "b"}, {"ct", "example.com", "--bogus"}, {"nosuch"}, {"version", "extra"}} {
		var stdout, stderr bytes.Buffer
		if code := execute(context.Background(), args, &stdout, &stderr, testCTDependencies("x", "x")); code != ExitUsageError {
			t.Errorf("args=%v code=%d", args, code)
		}
	}
	var stdout, stderr bytes.Buffer
	if code := execute(context.Background(), []string{"ct", "example.com", "--format", "csv"}, &stdout, &stderr, ctDependencies{clock: clock.Fixed{}, sources: map[string]ct.Source{"certspotter": failingSource{}, "crtsh": failingSource{}}}); code != ExitSourceUnavailable {
		t.Errorf("source failure code=%d", code)
	}
}

type failingSource struct{}

func (failingSource) Name() string { return "certspotter" }
func (failingSource) Search(context.Context, ct.Query) ([]ct.Certificate, error) {
	return nil, errors.New("down")
}

func TestCTUnavailableReason(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasPrefix(request.URL.Path, "/cert") {
			writer.WriteHeader(http.StatusForbidden)
			return
		}
		writer.WriteHeader(http.StatusBadGateway)
	}))
	defer server.Close()
	var stdout, stderr bytes.Buffer
	code := execute(context.Background(), []string{"ct", "example.com", "--format", "json"}, &stdout, &stderr, testCTDependencies(server.URL+"/cert", server.URL+"/crt"))
	if code != ExitSourceUnavailable {
		t.Fatalf("exit = %d; stderr=%s", code, stderr.String())
	}
	for _, want := range []string{
		"SCD-0002 [error] Certificate Transparency source is unavailable: certspotter (HTTP 403)",
		"SCD-0002 [error] Certificate Transparency source is unavailable: crtsh (HTTP 502)",
	} {
		if strings.Count(stderr.String(), want+"\n") != 1 {
			t.Fatalf("stderr missing %q once: %s", want, stderr.String())
		}
	}
	if stdout.Len() != 0 {
		t.Fatalf("failed ct wrote stdout: %s", stdout.String())
	}

	for _, test := range []struct {
		name     string
		err      error
		want     string
		unwanted string
	}{
		{name: "timeout", err: &ct.SourceError{Kind: ct.Unavailable, Source: "certspotter", Err: context.DeadlineExceeded, Timeout: true}, want: "unavailable: certspotter (timeout)"},
		{name: "canceled", err: &ct.SourceError{Kind: ct.Unavailable, Source: "certspotter", Err: context.Canceled}, want: "unavailable: certspotter\n", unwanted: "(HTTP"},
		{name: "plain", err: errors.New("down"), want: "unavailable: certspotter\n", unwanted: "(timeout)"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dependencies := ctDependencies{clock: clock.Fixed{}, sources: map[string]ct.Source{"certspotter": &fakeCTSource{name: "certspotter", err: test.err}}}
			var out, errOut bytes.Buffer
			code := execute(context.Background(), []string{"ct", "example.com", "--source", "certspotter", "--format", "json"}, &out, &errOut, dependencies)
			if code != ExitSourceUnavailable || !strings.Contains(errOut.String(), test.want) {
				t.Fatalf("exit=%d stderr=%s", code, errOut.String())
			}
			if test.unwanted != "" && strings.Contains(errOut.String(), test.unwanted) {
				t.Fatalf("stderr has unwanted reason: %s", errOut.String())
			}
		})
	}
}

func TestScanUnavailableReasonKeepsJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusBadGateway)
	}))
	defer server.Close()
	prober := &tlsprobe.Prober{Timeout: time.Second, Clock: clock.Fixed{Time: testNowScan}, Resolver: loopbackResolver{}}
	var stdout, stderr bytes.Buffer
	code := execute(context.Background(), []string{"scan", "--domain", "example.com", "--host", "127.0.0.1:1", "--format", "json"}, &stdout, &stderr, scanDependencies(server.URL, prober))
	if code != ExitSourceUnavailable || strings.Count(stderr.String(), "(HTTP 502)") != 2 {
		t.Fatalf("exit=%d stderr=%s", code, stderr.String())
	}
	if strings.Contains(stdout.String(), "(HTTP 502)") || !strings.Contains(stdout.String(), `"code":"SCD-0002"`) {
		t.Fatalf("JSON diagnostics changed: %s", stdout.String())
	}
}
