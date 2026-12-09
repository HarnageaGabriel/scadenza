package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HarnageaGabriel/scadenza/internal/azurekv"
	"github.com/HarnageaGabriel/scadenza/internal/inventory"
	"github.com/HarnageaGabriel/scadenza/internal/tlsprobe"
)

// derivedHostFixture returns a Certificate Transparency response that holds
// one certificate per given host name under example.com.
func derivedHostFixture(names ...string) string {
	records := make([]string, 0, len(names))
	for index, name := range names {
		fingerprint := strings.Repeat(string(rune('a'+index)), 64)
		records = append(records, fmt.Sprintf(
			`{"id":"%d","cert_sha256":"%s","dns_names":["%s"],"issuer":{"name":"CN=CA"},"not_before":"2026-01-01T00:00:00Z","not_after":"2026-04-01T00:00:00Z","revoked":false}`,
			index+1, fingerprint, name))
	}
	return "[" + strings.Join(records, ",") + "]"
}

// recordingProber remembers every host it was asked to probe and fails the
// probe, so a test can tell a host that was dialed from a host that was never
// dialed at all.
type recordingProber struct {
	mutex sync.Mutex
	hosts []string
}

func (prober *recordingProber) Probe(_ context.Context, host string, port int, _ string) (tlsprobe.Result, error) {
	prober.mutex.Lock()
	defer prober.mutex.Unlock()
	prober.hosts = append(prober.hosts, host+":"+strconv.Itoa(port))
	return tlsprobe.Result{Host: host, Port: port}, &tlsprobe.Error{
		Class: tlsprobe.ClassHandshakeFailed, Host: host, Port: port, Err: errors.New("scripted failure"),
	}
}

// probed returns the hosts the prober was asked to probe.
func (prober *recordingProber) probed() []string {
	prober.mutex.Lock()
	defer prober.mutex.Unlock()
	return append([]string(nil), prober.hosts...)
}

// TestScanAzureQPSRequiresKeyVault proves that --azure-qps without any
// --azure-keyvault is a usage error: the rate only configures the Key Vault
// source, so the option is rejected with exit 2 and SCD-0001 instead of being
// silently ignored. The same option is accepted once a vault is selected.
func TestScanAzureQPSRequiresKeyVault(t *testing.T) {
	t.Run("without a vault", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := execute(context.Background(), []string{"scan", "--azure-qps", "5", "--format", "json"},
			&stdout, &stderr, scanDependencies("x", fakeProber{}))
		if code != ExitUsageError {
			t.Fatalf("exit = %d; stderr=%s", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "SCD-0001") {
			t.Fatalf("stderr=%s", stderr.String())
		}
		if !strings.Contains(stderr.String(), "requires") || !strings.Contains(stderr.String(), "--azure-keyvault") {
			t.Fatalf("the diagnostic does not say the keyvault option is required: %s", stderr.String())
		}
	})
	t.Run("with a vault", func(t *testing.T) {
		dependencies := scanDependencies("x", fakeProber{})
		dependencies.loadAzure = func(azurekv.LoadOptions) (azurekv.Source, error) {
			return azureSourceStub{}, nil
		}
		var stdout, stderr bytes.Buffer
		code := execute(context.Background(), []string{
			"scan", "--azure-keyvault", "https://demo.vault.azure.net", "--azure-qps", "5", "--format", "json",
		}, &stdout, &stderr, dependencies)
		if code != ExitOK {
			t.Fatalf("exit = %d; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
		if strings.Contains(stderr.String(), "SCD-0001") {
			t.Fatalf("the rate was rejected although a vault was selected: %s", stderr.String())
		}
	})
}

// TestScanMinCoverageRange proves that --min-coverage accepts the documented
// range 0 to 100 and rejects every value outside it with exit 2 and SCD-0001:
// the threshold is never clamped to the range behind the user's back.
func TestScanMinCoverageRange(t *testing.T) {
	prober := fakeProber{results: map[string]tlsprobe.Result{
		"127.0.0.1:1": {
			Fingerprint: strings.Repeat("a", 64), Names: []string{"example.com"}, Issuer: "CN=Live",
			NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:  time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC), Trusted: true,
		},
	}}
	for _, test := range []struct {
		name           string
		value          string
		wantUsageError bool
	}{
		{name: "below the range", value: "-1", wantUsageError: true},
		{name: "above the range", value: "101", wantUsageError: true},
		{name: "the lower bound", value: "0"},
		{name: "the upper bound", value: "100"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := execute(context.Background(), []string{
				"scan", "--from-ct=false", "--host", "127.0.0.1:1", "--fail-on", "none",
				"--min-coverage", test.value, "--format", "json",
			}, &stdout, &stderr, scanDependencies("x", prober))
			if test.wantUsageError {
				if code != ExitUsageError {
					t.Fatalf("exit = %d; stderr=%s", code, stderr.String())
				}
				if !strings.Contains(stderr.String(), "SCD-0001") {
					t.Fatalf("stderr=%s", stderr.String())
				}
				return
			}
			if code != ExitOK {
				t.Fatalf("exit = %d; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
			}
			if strings.Contains(stderr.String(), "SCD-0001") {
				t.Fatalf("the threshold inside the documented range was rejected: %s", stderr.String())
			}
		})
	}
}

// TestScanMaxHostsProbesOnlyDerivedHostsUnderTheCap proves that --max-hosts
// trims the Certificate Transparency derived hosts: with a cap of one and two
// derived hosts only one of them is probed, the other one is listed as
// unresolved with the reason host-cap, and it never appears in probe_errors
// because it was never dialed.
func TestScanMaxHostsProbesOnlyDerivedHostsUnderTheCap(t *testing.T) {
	server := certSpotterServer(t, derivedHostFixture("api.example.com", "shop.example.com"))
	prober := &recordingProber{}
	var stdout, stderr bytes.Buffer
	code := execute(context.Background(), []string{
		"scan", "--domain", "example.com", "--source", "certspotter", "--max-hosts", "1", "--format", "json",
	}, &stdout, &stderr, scanDependencies(server.URL, prober))
	if code != ExitOK {
		t.Fatalf("exit = %d; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	// The domain itself is an explicit target and is always probed; the cap
	// only ever trims the derived hosts.
	derived := []string{}
	for _, host := range prober.probed() {
		if host != "example.com:443" {
			derived = append(derived, host)
		}
	}
	if len(derived) != 1 || derived[0] != "api.example.com:443" {
		t.Fatalf("derived hosts probed = %v; want only api.example.com:443", derived)
	}

	document := decodeScanDocument(t, stdout.Bytes())
	if reason := unresolvedReason(document, "shop.example.com:443"); reason != "host-cap" {
		t.Fatalf("the capped host is not reported as host-cap: %v", document.Unresolved)
	}
	if class := probeErrorClass(document, "shop.example.com"); class != "" {
		t.Fatalf("the capped host was probed: %v", document.ProbeErrors)
	}
}

// TestScanMaxHostsDiagnosticOnlyWhenHostsAreDropped proves that SCD-0009 is
// written only when hosts were actually dropped by the --max-hosts cap: a
// scan whose derived hosts exactly fill the cap is complete and stays quiet.
func TestScanMaxHostsDiagnosticOnlyWhenHostsAreDropped(t *testing.T) {
	for _, test := range []struct {
		name      string
		hosts     []string
		cap       string
		wantLimit bool
	}{
		{name: "the derived hosts fill the cap", hosts: []string{"api.example.com", "shop.example.com"}, cap: "2"},
		{name: "one derived host is over the cap", hosts: []string{"api.example.com", "shop.example.com", "web.example.com"}, cap: "2", wantLimit: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := certSpotterServer(t, derivedHostFixture(test.hosts...))
			var stdout, stderr bytes.Buffer
			code := execute(context.Background(), []string{
				"scan", "--domain", "example.com", "--source", "certspotter", "--max-hosts", test.cap, "--format", "json",
			}, &stdout, &stderr, scanDependencies(server.URL, fakeProber{}))
			if code != ExitOK {
				t.Fatalf("exit = %d; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
			}
			document := decodeScanDocument(t, stdout.Bytes())
			printed := strings.Contains(stderr.String(), "SCD-0009")
			if printed != test.wantLimit {
				t.Fatalf("SCD-0009 printed = %v, want %v; stderr=%s", printed, test.wantLimit, stderr.String())
			}
			if hasDiagnostic(document, "SCD-0009") != test.wantLimit {
				t.Fatalf("SCD-0009 in the document = %v, want %v", hasDiagnostic(document, "SCD-0009"), test.wantLimit)
			}
		})
	}
}

// TestScanAzureCoverageStatusInScanDocument proves that the coverage entry of
// the Azure Key Vault source in the scan document reports the real state of
// the source: partial when one vault answered and another one failed, failed
// when every vault failed, and ok when every vault answered.
func TestScanAzureCoverageStatusInScanDocument(t *testing.T) {
	first := "https://first.vault.azure.net"
	second := "https://second.vault.azure.net"
	certificate := azurekv.Certificate{
		Fingerprint: strings.Repeat("b", 64),
		Serial:      "b1",
		Names:       []string{"api.example.com"},
		NotBefore:   time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC),
		NotAfter:    time.Date(2026, 2, 1, 1, 0, 0, 0, time.UTC),
		Facts:       azurekv.Facts{Name: "api", Vault: "first.vault.azure.net", Version: "1", Issuer: "CN=Example"},
	}
	for _, test := range []struct {
		name         string
		problems     []azurekv.Problem
		certificates []azurekv.Certificate
		wantStatus   string
		wantExit     int
	}{
		{
			name:         "one vault answered and one was unauthorized",
			problems:     []azurekv.Problem{{Kind: azurekv.ErrorUnauthorized, HTTPStatus: 401, VaultHost: "second.vault.azure.net", VaultUnavailable: true}},
			certificates: []azurekv.Certificate{certificate},
			wantStatus:   inventory.SourceStatusPartial,
			wantExit:     ExitOK,
		},
		{
			name: "every vault was unauthorized",
			problems: []azurekv.Problem{
				{Kind: azurekv.ErrorUnauthorized, HTTPStatus: 401, VaultHost: "first.vault.azure.net", VaultUnavailable: true},
				{Kind: azurekv.ErrorUnauthorized, HTTPStatus: 401, VaultHost: "second.vault.azure.net", VaultUnavailable: true},
			},
			wantStatus: inventory.SourceStatusFailed,
			wantExit:   ExitSourceUnavailable,
		},
		{
			name:         "every vault answered",
			certificates: []azurekv.Certificate{certificate},
			wantStatus:   inventory.SourceStatusOK,
			wantExit:     ExitOK,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dependencies := scanDependencies("x", fakeProber{})
			dependencies.loadAzure = func(azurekv.LoadOptions) (azurekv.Source, error) {
				return azureSourceStub{certificates: test.certificates, problems: test.problems}, nil
			}
			var stdout, stderr bytes.Buffer
			code := execute(context.Background(), []string{
				"scan", "--azure-keyvault", first, "--azure-keyvault", second, "--format", "json",
			}, &stdout, &stderr, dependencies)
			if code != test.wantExit {
				t.Fatalf("exit = %d; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
			}
			sources := sourceCoverage(stdout.Bytes())
			coverage, ok := sources[azurekv.SourceName]
			if !ok {
				t.Fatalf("the coverage has no %s entry: %v", azurekv.SourceName, sources)
			}
			if coverage.Status != test.wantStatus {
				t.Fatalf("%s coverage = %+v, want status %q", azurekv.SourceName, coverage, test.wantStatus)
			}
			if coverage.Detail == "" {
				t.Fatalf("the coverage entry has no detail: %+v", coverage)
			}
		})
	}
}

// TestScanUnresolvedDetailsExplainTheReason proves that every unresolved name
// explains itself: a host dropped by the --max-hosts cap says that it is
// beyond the cap and that the cap can be increased, and a Certificate
// Transparency name that is not a valid host name says so and carries the
// sanitized name.
func TestScanUnresolvedDetailsExplainTheReason(t *testing.T) {
	server := certSpotterServer(t, derivedHostFixture("api.example.com", "shop.example.com", "bad name.example.com"))
	var stdout, stderr bytes.Buffer
	code := execute(context.Background(), []string{
		"scan", "--domain", "example.com", "--source", "certspotter", "--max-hosts", "1", "--format", "json",
	}, &stdout, &stderr, scanDependencies(server.URL, fakeProber{}))
	if code != ExitOK {
		t.Fatalf("exit = %d; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	document := decodeScanDocument(t, stdout.Bytes())
	details := map[string]string{}
	for _, entry := range document.Unresolved {
		details[entry.Reason] = entry.Detail
	}
	if got := details["host-cap"]; got != "beyond --max-hosts; increase the cap to probe it" {
		t.Fatalf("host-cap detail = %q", got)
	}
	if got := details["invalid-name"]; got != "the Certificate Transparency name is not a valid host name: bad name.example.com" {
		t.Fatalf("invalid-name detail = %q", got)
	}
}
