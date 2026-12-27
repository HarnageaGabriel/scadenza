package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HarnageaGabriel/scadenza/internal/clock"
	"github.com/HarnageaGabriel/scadenza/internal/ct"
)

type recordingHistorySource struct {
	fakeCTSource
	lastQuery ct.Query
}

func (s *recordingHistorySource) Search(ctx context.Context, query ct.Query) ([]ct.Certificate, error) {
	s.lastQuery = query
	return s.fakeCTSource.Search(ctx, query)
}

func (s *recordingHistorySource) SearchResult(ctx context.Context, query ct.Query) (ct.Result, error) {
	s.lastQuery = query
	return s.fakeCTSource.SearchResult(ctx, query)
}

func historyCertificate(fingerprint string, serial string, names []string, notBefore, notAfter time.Time) ct.Certificate {
	return ct.Certificate{
		Fingerprint:  fingerprint,
		Serial:       serial,
		SubjectNames: names,
		Issuer:       "CN=Example Root",
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		Source:       "certspotter",
		DedupKey:     serial,
	}
}

func historyRecords() []ct.Certificate {
	return []ct.Certificate{
		historyCertificate(strings.Repeat("a", 64), "a1", []string{"example.com"},
			time.Date(2025, 11, 15, 0, 0, 0, 0, time.UTC), time.Date(2026, 2, 13, 0, 0, 0, 0, time.UTC)),
		historyCertificate(strings.Repeat("b", 64), "a2", []string{"example.com"},
			time.Date(2026, 1, 14, 0, 0, 0, 0, time.UTC), time.Date(2026, 4, 14, 0, 0, 0, 0, time.UTC)),
	}
}

func historyDependencies(sources map[string]ct.Source) ctDependencies {
	return ctDependencies{
		clock:   clock.Fixed{Time: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)},
		sources: sources,
	}
}

func TestHistoryGoldenFormats(t *testing.T) {
	source := &fakeCTSource{name: "certspotter", certificates: historyRecords()}
	dependencies := historyDependencies(map[string]ct.Source{"certspotter": source})
	for _, format := range []string{"table", "json"} {
		t.Run(format, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := execute(context.Background(), []string{"history", "Example.COM", "--source", "certspotter", "--format", format}, &stdout, &stderr, dependencies)
			if code != ExitOK {
				t.Fatalf("exit = %d; stderr=%s", code, stderr.String())
			}
			want, err := os.ReadFile(filepath.Join("..", "..", "testdata", "golden", "history."+format+".golden"))
			if err != nil {
				t.Fatal(err)
			}
			if normalizeLines(stdout.String()) != normalizeLines(string(want)) {
				t.Fatalf("output mismatch\nwant:\n%s\ngot:\n%s", want, stdout.String())
			}
		})
	}
}

func TestHistoryNormal(t *testing.T) {
	source := &recordingHistorySource{fakeCTSource: fakeCTSource{name: "certspotter", certificates: historyRecords()}}
	var stdout, stderr bytes.Buffer
	code := execute(context.Background(), []string{"history", "example.com", "--format", "json"}, &stdout, &stderr,
		historyDependencies(map[string]ct.Source{"certspotter": source, "crtsh": &fakeCTSource{name: "crtsh"}}))
	if code != ExitOK {
		t.Fatalf("exit = %d; stderr=%s", code, stderr.String())
	}
	output := stdout.String()
	for _, want := range []string{`"schema_version":"scadenza.history/v1"`, `"domain":"example.com"`, `"sources_used":["certspotter"]`, `"source_depth":"unexpired-only"`, `"issuances":2`} {
		if !strings.Contains(output, want) {
			t.Fatalf("output missing %q: %s", want, output)
		}
	}
	if source.lastQuery.IncludeExpired {
		t.Fatal("the expired flag was not propagated")
	}
}

func TestHistoryExpiredFlag(t *testing.T) {
	expired := historyCertificate(strings.Repeat("a", 64), "old", []string{"example.com"},
		time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2025, 4, 1, 0, 0, 0, 0, time.UTC))
	current := historyCertificate(strings.Repeat("b", 64), "new", []string{"example.com"},
		time.Date(2026, 1, 14, 0, 0, 0, 0, time.UTC), time.Date(2026, 4, 14, 0, 0, 0, 0, time.UTC))
	source := &recordingHistorySource{fakeCTSource: fakeCTSource{name: "crtsh", certificates: []ct.Certificate{expired, current}}}
	dependencies := historyDependencies(map[string]ct.Source{"crtsh": source})

	var stdout, stderr bytes.Buffer
	code := execute(context.Background(), []string{"history", "example.com", "--source", "crtsh", "--expired", "--format", "json"}, &stdout, &stderr, dependencies)
	if code != ExitOK {
		t.Fatalf("exit = %d; stderr=%s", code, stderr.String())
	}
	if !source.lastQuery.IncludeExpired {
		t.Fatal("--expired was not passed to the source")
	}
	for _, want := range []string{`"source_depth":"includes-expired"`, `"issuances":2`} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("output missing %q: %s", want, stdout.String())
		}
	}

	stdout.Reset()
	stderr.Reset()
	source.lastQuery = ct.Query{}
	code = execute(context.Background(), []string{"history", "example.com", "--source", "crtsh", "--format", "json"}, &stdout, &stderr, dependencies)
	if code != ExitOK {
		t.Fatalf("exit = %d; stderr=%s", code, stderr.String())
	}
	if source.lastQuery.IncludeExpired {
		t.Fatal("--expired defaulted to true")
	}
	for _, want := range []string{`"source_depth":"unexpired-only"`, `"issuances":1`} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("output missing %q: %s", want, stdout.String())
		}
	}
}

func TestHistoryTwoGroups(t *testing.T) {
	second := historyCertificate(strings.Repeat("c", 64), "c1", []string{"a.example.com"},
		time.Date(2026, 1, 20, 0, 0, 0, 0, time.UTC), time.Date(2026, 4, 20, 0, 0, 0, 0, time.UTC))
	records := append(historyRecords(), second)
	source := &fakeCTSource{name: "certspotter", certificates: records}
	var stdout, stderr bytes.Buffer
	code := execute(context.Background(), []string{"history", "example.com", "--source", "certspotter", "--format", "table"}, &stdout, &stderr,
		historyDependencies(map[string]ct.Source{"certspotter": source}))
	if code != ExitOK {
		t.Fatalf("exit = %d; stderr=%s", code, stderr.String())
	}
	if got := strings.Count(stdout.String(), "\n"); got < 5 {
		t.Fatalf("expected a header, two rows, a note; got %d lines:\n%s", got, stdout.String())
	}
	for _, want := range []string{"example.com", "a.example.com"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("table missing %q:\n%s", want, stdout.String())
		}
	}
}

func TestHistoryNoResults(t *testing.T) {
	source := &fakeCTSource{name: "certspotter"}
	var stdout, stderr bytes.Buffer
	code := execute(context.Background(), []string{"history", "example.com", "--source", "certspotter"}, &stdout, &stderr,
		historyDependencies(map[string]ct.Source{"certspotter": source}))
	if code != ExitOK {
		t.Fatalf("exit = %d, want %d; stderr=%s", code, ExitOK, stderr.String())
	}
	for _, want := range []string{"HISTORY domain=example.com sources=certspotter depth=unexpired-only\n", "NAMES  ISSUANCES  FIRST ISSUED  LAST ISSUED  LIFETIME  MEDIAN DAYS  REGULAR  ISSUERS\n"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("empty table missing %q:\n%s", want, stdout.String())
		}
	}
}

func TestHistoryArgumentValidation(t *testing.T) {
	cases := []struct {
		args []string
		diag bool
	}{
		{args: []string{"history"}},
		{args: []string{"history", "one.example.com", "two.example.com"}},
		{args: []string{"history", "https://example.com"}, diag: true},
		{args: []string{"history", "example.com", "--format", "csv"}, diag: true},
		{args: []string{"history", "example.com", "--source", "unknown"}, diag: true},
		{args: []string{"history", "example.com", "--max-duration", "-1s"}, diag: true},
	}
	for _, test := range cases {
		var stdout, stderr bytes.Buffer
		code := execute(context.Background(), test.args, &stdout, &stderr, historyDependencies(map[string]ct.Source{}))
		if code != ExitUsageError || (test.diag && !strings.Contains(stderr.String(), "SCD-0001")) {
			t.Fatalf("args=%v exit=%d stderr=%s", test.args, code, stderr.String())
		}
	}
}

func TestHistorySourceUnavailable(t *testing.T) {
	sources := map[string]ct.Source{
		"certspotter": &fakeCTSource{name: "certspotter", err: errors.New("down")},
		"crtsh":       &fakeCTSource{name: "crtsh", err: errors.New("down")},
	}
	var stdout, stderr bytes.Buffer
	code := execute(context.Background(), []string{"history", "example.com"}, &stdout, &stderr, historyDependencies(sources))
	if code != ExitSourceUnavailable {
		t.Fatalf("exit = %d, want %d; stderr=%s", code, ExitSourceUnavailable, stderr.String())
	}
	if !strings.Contains(stderr.String(), "SCD-0002") || !strings.Contains(stderr.String(), "SCD-0007") {
		t.Fatalf("missing source diagnostics: %s", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("the failed run reported a document: %s", stdout.String())
	}
}

func TestHistoryHelp(t *testing.T) {
	for _, args := range [][]string{{"history", "--help"}, {"help", "history"}} {
		var stdout, stderr bytes.Buffer
		if code := execute(context.Background(), args, &stdout, &stderr, historyDependencies(map[string]ct.Source{})); code != ExitOK {
			t.Fatalf("args %v: exit = %d; stderr=%s", args, code, stderr.String())
		}
		for _, want := range []string{"history <domain>", "--source", "--expired", "--format", "--max-duration"} {
			if !strings.Contains(stdout.String(), want) {
				t.Errorf("help missing %q:\n%s", want, stdout.String())
			}
		}
	}
}
