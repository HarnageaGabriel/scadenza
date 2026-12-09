package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/HarnageaGabriel/scadenza/internal/safefile"
)

// TestLoadResolvesPathsAgainstTheConfigDirectory pins the documented promise
// that a relative hostsFile or kube.ownershipFile is resolved against the
// directory of the configuration file, while an absolute path is used
// unchanged (docs/configuration.md). The absolute path is built with
// filepath.Join of a temporary directory, so it is absolute on every platform.
func TestLoadResolvesPathsAgainstTheConfigDirectory(t *testing.T) {
	directory := t.TempDir()
	absoluteHosts := filepath.Join(directory, "hosts.txt")
	absoluteOwnership := filepath.Join(directory, "owners.yaml")
	if !filepath.IsAbs(absoluteHosts) || !filepath.IsAbs(absoluteOwnership) {
		t.Fatalf("%q and %q must be absolute", absoluteHosts, absoluteOwnership)
	}
	cases := []struct {
		name          string
		hostsFile     string
		ownershipFile string
		wantHosts     string
		wantOwnership string
	}{
		{
			name:          "an absolute path is used unchanged",
			hostsFile:     absoluteHosts,
			ownershipFile: absoluteOwnership,
			wantHosts:     absoluteHosts,
			wantOwnership: absoluteOwnership,
		},
		{
			name:          "a relative path is resolved against the config directory",
			hostsFile:     "hosts.txt",
			ownershipFile: "owners.yaml",
			wantHosts:     filepath.Join(directory, "hosts.txt"),
			wantOwnership: filepath.Join(directory, "owners.yaml"),
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			path := filepath.Join(directory, "scadenza.yaml")
			document := "version: 1\n" +
				"hostsFile: '" + testCase.hostsFile + "'\n" +
				"kube:\n  enabled: true\n  ownershipFile: '" + testCase.ownershipFile + "'\n"
			if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := Load(path)
			if err != nil {
				t.Fatal(err)
			}
			if loaded.HostsFile != testCase.wantHosts {
				t.Errorf("hostsFile = %q, want %q", loaded.HostsFile, testCase.wantHosts)
			}
			if loaded.Kube.OwnershipFile != testCase.wantOwnership {
				t.Errorf("ownershipFile = %q, want %q", loaded.Kube.OwnershipFile, testCase.wantOwnership)
			}
		})
	}
}

// TestParseBoundsPortAndMinCoverage pins the documented bounds: a port is 1 to
// 65535 and a minCoverage is 0 to 100 (docs/configuration.md, docs/cli/scan.md).
// A value outside the bounds is an invalid configuration, which the command
// line reports as SCD-0022.
func TestParseBoundsPortAndMinCoverage(t *testing.T) {
	cases := []struct {
		name         string
		document     string
		wantPort     *int
		wantCoverage *int
	}{
		{name: "port 1 is accepted", document: "version: 1\nport: 1\n", wantPort: intPointer(1)},
		{name: "port 65535 is accepted", document: "version: 1\nport: 65535\n", wantPort: intPointer(65535)},
		{name: "minCoverage 0 is accepted", document: "version: 1\npolicy:\n  minCoverage: 0\n", wantCoverage: intPointer(0)},
		{name: "minCoverage 100 is accepted", document: "version: 1\npolicy:\n  minCoverage: 100\n", wantCoverage: intPointer(100)},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			parsed, err := Parse([]byte(testCase.document))
			if err != nil {
				t.Fatalf("Parse(%q) err = %v, want no error", testCase.document, err)
			}
			if testCase.wantPort != nil {
				if parsed.Port == nil || *parsed.Port != *testCase.wantPort {
					t.Errorf("port = %v, want %d", parsed.Port, *testCase.wantPort)
				}
			}
			if testCase.wantCoverage != nil {
				if parsed.Policy.MinCoverage == nil || *parsed.Policy.MinCoverage != *testCase.wantCoverage {
					t.Errorf("minCoverage = %v, want %d", parsed.Policy.MinCoverage, *testCase.wantCoverage)
				}
			}
		})
	}

	rejected := []struct {
		name     string
		document string
	}{
		{name: "port 0 is rejected", document: "version: 1\nport: 0\n"},
		{name: "port 65536 is rejected", document: "version: 1\nport: 65536\n"},
		{name: "minCoverage 101 is rejected", document: "version: 1\npolicy:\n  minCoverage: 101\n"},
		{name: "a negative minCoverage is rejected", document: "version: 1\npolicy:\n  minCoverage: -1\n"},
	}
	for _, testCase := range rejected {
		t.Run(testCase.name, func(t *testing.T) {
			parsed, err := Parse([]byte(testCase.document))
			if err == nil {
				t.Fatalf("Parse(%q) = %+v, want ErrInvalid", testCase.document, parsed)
			}
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("Parse(%q) err = %v, want ErrInvalid", testCase.document, err)
			}
		})
	}
}

// TestParseRenewalDeclarationValues pins the documented promise that the only
// accepted renewal declaration is manual, that surrounding spaces and a
// different case are ignored, and that any other value is rejected
// (docs/configuration.md).
func TestParseRenewalDeclarationValues(t *testing.T) {
	accepted := []string{"manual", " Manual ", "MANUAL", "  manual  ", "mAnUaL"}
	for _, value := range accepted {
		t.Run("accepted: "+value, func(t *testing.T) {
			document := "version: 1\nrenewal:\n  example.com: '" + value + "'\n"
			parsed, err := Parse([]byte(document))
			if err != nil {
				t.Fatalf("Parse(%q) err = %v, want no error", document, err)
			}
			if len(parsed.Renewal) != 1 || parsed.Renewal["example.com"] != RenewalManual {
				t.Fatalf("renewal = %v, want {example.com: manual}", parsed.Renewal)
			}
		})
	}
	rejected := []string{"automatic", "auto", "manually", "manual renewal", "yes", "manualautomatic"}
	for _, value := range rejected {
		t.Run("rejected: "+value, func(t *testing.T) {
			document := "version: 1\nrenewal:\n  example.com: '" + value + "'\n"
			parsed, err := Parse([]byte(document))
			if err == nil {
				t.Fatalf("Parse(%q) = %+v, want ErrInvalid", document, parsed)
			}
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("Parse(%q) err = %v, want ErrInvalid", document, err)
			}
		})
	}
}

// TestLoadHonoursTheOneMebibyteCap pins the documented size cap: the
// configuration file is read under a 1 MiB cap, so a file of valid content
// below the cap loads and a file over the cap fails with the size error
// (docs/configuration.md).
func TestLoadHonoursTheOneMebibyteCap(t *testing.T) {
	if MaxFileBytes != 1<<20 {
		t.Fatalf("MaxFileBytes = %d, want the documented 1 MiB cap", MaxFileBytes)
	}
	directory := t.TempDir()
	large := filepath.Join(directory, "large.yaml")
	// 768 KiB of comment lines: valid content with exactly one document.
	if err := os.WriteFile(large, []byte(commentDocument(768*1024)), 0o600); err != nil {
		t.Fatal(err)
	}
	parsed, err := Load(large)
	if err != nil {
		t.Fatalf("a 768 KiB configuration file must load: %v", err)
	}
	if parsed.Version != 1 {
		t.Fatalf("version = %d, want 1", parsed.Version)
	}

	over := filepath.Join(directory, "over.yaml")
	// One byte over the documented 1 MiB cap.
	if err := os.WriteFile(over, []byte(commentDocument((1<<20)+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(over); !errors.Is(err, safefile.ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

// commentDocument returns a valid one-document configuration file of exactly
// size bytes: a version key followed by comment lines.
func commentDocument(size int) string {
	header := "version: 1\n"
	body := size - len(header)
	if body < 0 {
		panic("the size is too small for a configuration document")
	}
	var builder strings.Builder
	builder.WriteString(header)
	line := "#" + strings.Repeat("x", 78) + "\n"
	for body >= len(line) {
		builder.WriteString(line)
		body -= len(line)
	}
	switch body {
	case 0:
	case 1:
		builder.WriteString("#")
	default:
		builder.WriteString("#" + strings.Repeat("x", body-2) + "\n")
	}
	return builder.String()
}

// intPointer returns a pointer to value, for the expected values of a table.
func intPointer(value int) *int {
	return &value
}
