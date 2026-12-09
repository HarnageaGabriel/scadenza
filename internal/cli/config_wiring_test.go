package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/HarnageaGabriel/scadenza/internal/config"
	"github.com/HarnageaGabriel/scadenza/internal/ct"
	"github.com/google/go-cmp/cmp"
)

// recordingDomainsSource is a Certificate Transparency source that records the
// domains it was asked about and answers with no certificates, so a test can
// see which domain the scan really queried.
type recordingDomainsSource struct {
	mutex   sync.Mutex
	queried []string
}

func (source *recordingDomainsSource) Name() string { return "certspotter" }

func (source *recordingDomainsSource) Search(_ context.Context, query ct.Query) ([]ct.Certificate, error) {
	source.mutex.Lock()
	defer source.mutex.Unlock()
	source.queried = append(source.queried, query.Domain)
	return nil, nil
}

// domains returns the domains the source was asked about.
func (source *recordingDomainsSource) domains() []string {
	source.mutex.Lock()
	defer source.mutex.Unlock()
	return append([]string(nil), source.queried...)
}

// TestScanDefaultFailOnMatchesTheConfigPackage pins the documented default
// failure policy: the --fail-on default of the scan command is the list the
// config package documents (docs/cli/scan.md, docs/configuration.md). The
// command line and the config package hold the list separately, so this test
// fails as soon as the two drift apart.
func TestScanDefaultFailOnMatchesTheConfigPackage(t *testing.T) {
	command := newScanCommand(&bytes.Buffer{}, &bytes.Buffer{}, ctDependencies{}, &runState{})
	failOn := command.Flags().Lookup("fail-on")
	if failOn == nil {
		t.Fatal("the scan command has no --fail-on flag")
	}
	documented := []string{"live_only", "not-compliant-at-issuance", "renew-before-exceeds-lifetime", "renewal-degraded"}
	flagDefault := strings.Split(failOn.DefValue, ",")
	if diff := cmp.Diff(documented, flagDefault); diff != "" {
		t.Errorf("the --fail-on default is not the documented one (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(documented, config.DefaultFailOn()); diff != "" {
		t.Errorf("config.DefaultFailOn() is not the documented default (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(flagDefault, config.DefaultFailOn()); diff != "" {
		t.Errorf("the --fail-on default and config.DefaultFailOn() drifted apart (-flag +config):\n%s", diff)
	}
}

// TestScanDomainFlagWinsOverTheConfigFile pins the documented precedence: a
// command-line flag always wins over the configuration file
// (docs/configuration.md), so the domain that is scanned and queried is the
// one given on the command line and not the one the file lists.
func TestScanDomainFlagWinsOverTheConfigFile(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "scadenza.yaml")
	if err := os.WriteFile(path, []byte("version: 1\ndomains: [file.example.com]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	source := &recordingDomainsSource{}
	dependencies := scanDependencies("x", fakeProber{})
	dependencies.sources = map[string]ct.Source{"certspotter": source}
	var stdout, stderr bytes.Buffer
	code := execute(context.Background(), []string{
		"scan", "--config", path, "--domain", "flag.example.com", "--source", "certspotter", "--format", "json",
	}, &stdout, &stderr, dependencies)
	if code != ExitOK {
		t.Fatalf("exit = %d; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	queried := source.domains()
	if diff := cmp.Diff([]string{"flag.example.com"}, queried); diff != "" {
		t.Fatalf("the queried domains are not the command line domain (-want +got):\n%s", diff)
	}
	if strings.Contains(stdout.String(), "file.example.com") {
		t.Fatalf("the domain of the configuration file was scanned: %s", stdout.String())
	}
}

// TestScanReportsAnOutOfRangeConfigNumberAsSCD0022 pins the documented
// behavior: a port or a minCoverage outside its documented range is an invalid
// configuration, so the scan stops with a usage error reported as SCD-0022
// (docs/configuration.md).
func TestScanReportsAnOutOfRangeConfigNumberAsSCD0022(t *testing.T) {
	cases := []struct {
		name     string
		document string
	}{
		{name: "port zero", document: "version: 1\nport: 0\n"},
		{name: "port above maximum", document: "version: 1\nport: 65536\n"},
		{name: "negative minCoverage", document: "version: 1\npolicy:\n  minCoverage: -1\n"},
		{name: "minCoverage above maximum", document: "version: 1\npolicy:\n  minCoverage: 101\n"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			directory := t.TempDir()
			path := filepath.Join(directory, "scadenza.yaml")
			if err := os.WriteFile(path, []byte(testCase.document), 0o600); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			code := execute(context.Background(), []string{"scan", "--config", path}, &stdout, &stderr, scanDependencies("x", fakeProber{}))
			if code != ExitUsageError {
				t.Fatalf("exit = %d; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
			}
			if !strings.Contains(stderr.String(), "SCD-0022") {
				t.Fatalf("stderr = %s, want SCD-0022", stderr.String())
			}
		})
	}
}
