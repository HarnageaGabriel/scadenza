package cli

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HarnageaGabriel/scadenza/internal/clock"
)

func diffDependencies() ctDependencies {
	return ctDependencies{clock: clock.Fixed{Time: time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)}}
}

func writeDiffFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func diffOldScan() string {
	return fmt.Sprintf(`{
"schema_version":"scadenza.scan/v1",
"generated_at":"2026-12-26T12:00:00Z",
"certificates":[
{"fingerprint_sha256":"%s","names":["example.com"],"public":true,"correlation_method":"sha256","owners":[],"renewal":{"mode":"automatic","health":"healthy"}},
{"fingerprint_sha256":"%s","names":["old.example.com"],"public":true,"correlation_method":"sha256","owners":[],"renewal":{"mode":"automatic","health":"healthy"}}
],
"findings":[{"kind":"ct_only","fingerprint":"%s","names":["old.example.com"],"detail":"ct only"}],
"coverage":{"ratio":1,"sources":[{"name":"tls","status":"ok"}]}
}`, strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("b", 64))
}

func diffNewScan() string {
	return fmt.Sprintf(`{
"schema_version":"scadenza.scan/v1",
"generated_at":"2026-12-27T12:00:00Z",
"certificates":[
{"fingerprint_sha256":"%s","names":["example.com"],"public":true,"correlation_method":"sha256","owners":[],"renewal":{"mode":"manual","health":"degraded"}},
{"fingerprint_sha256":"%s","names":["new.example.com"],"public":true,"correlation_method":"sha256","owners":[],"renewal":{"mode":"manual","health":"healthy"}}
],
"findings":[{"kind":"live_only","fingerprint":"%s","names":["new.example.com"],"detail":"live only"}],
"coverage":{"ratio":0.5,"sources":[{"name":"tls","status":"failed"}]}
}`, strings.Repeat("a", 64), strings.Repeat("c", 64), strings.Repeat("c", 64))
}

func diffFixturePaths(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	return writeDiffFile(t, dir, "old.json", diffOldScan()), writeDiffFile(t, dir, "new.json", diffNewScan())
}

func TestDiffGoldenFormats(t *testing.T) {
	oldPath, newPath := diffFixturePaths(t)
	for _, format := range []string{"table", "json"} {
		t.Run(format, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := execute(context.Background(), []string{"diff", "--format", format, oldPath, newPath}, &stdout, &stderr, diffDependencies())
			if code != ExitOK {
				t.Fatalf("exit = %d; stderr=%s", code, stderr.String())
			}
			path := filepath.Join("..", "..", "testdata", "golden", "diff."+format+".golden")
			if *updateGolden {
				if err := os.WriteFile(path, []byte(normalizeLines(stdout.String())), 0o600); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if normalizeLines(stdout.String()) != normalizeLines(string(want)) {
				t.Fatalf("output mismatch\nwant:\n%s\ngot:\n%s", want, stdout.String())
			}
		})
	}
}

func TestDiffIdentical(t *testing.T) {
	oldPath, _ := diffFixturePaths(t)
	var stdout, stderr bytes.Buffer
	code := execute(context.Background(), []string{"diff", oldPath, oldPath}, &stdout, &stderr, diffDependencies())
	if code != ExitOK {
		t.Fatalf("exit = %d; stderr=%s", code, stderr.String())
	}
	output := stdout.String()
	if !strings.Contains(output, "SUMMARY added=0 removed=0 changed=0 regressions=0") {
		t.Fatalf("missing zero summary:\n%s", output)
	}
	for _, section := range []string{"ADDED", "REMOVED", "CHANGED", "FINDINGS ADDED", "FINDINGS RESOLVED", "REGRESSIONS", "COVERAGE"} {
		for _, line := range strings.Split(output, "\n") {
			if line == section {
				t.Errorf("empty section %q was printed:\n%s", section, output)
			}
		}
	}
}

func TestDiffFailOnRegression(t *testing.T) {
	oldPath, newPath := diffFixturePaths(t)
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"without flag", []string{"diff", oldPath, newPath}, ExitOK},
		{"with flag", []string{"diff", "--fail-on-regression", oldPath, newPath}, ExitFindingsPresent},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := execute(context.Background(), test.args, &stdout, &stderr, diffDependencies()); code != test.want {
				t.Fatalf("exit = %d, want %d; stderr=%s", code, test.want, stderr.String())
			}
			if stdout.Len() == 0 {
				t.Fatal("no document was written")
			}
		})
	}
}

func TestDiffInvalidInputs(t *testing.T) {
	dir := t.TempDir()
	valid := writeDiffFile(t, dir, "valid.json", diffOldScan())
	schema := writeDiffFile(t, dir, "schema.json", `{"schema_version":"scadenza.scan/v2"}`)
	invalid := writeDiffFile(t, dir, "invalid.json", `{`)
	missing := filepath.Join(dir, "missing.json")
	cases := []struct {
		name string
		old  string
		new  string
		code string
	}{
		{"schema mismatch", schema, valid, "SCD-0036"},
		{"invalid json", invalid, valid, "SCD-0036"},
		{"missing file", missing, valid, "SCD-0036"},
		{"standard input", "-", valid, "SCD-0001"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := execute(context.Background(), []string{"diff", test.old, test.new}, &stdout, &stderr, diffDependencies())
			if code != ExitUsageError {
				t.Fatalf("exit = %d, want %d; stderr=%s", code, ExitUsageError, stderr.String())
			}
			if !strings.Contains(stderr.String(), test.code) {
				t.Errorf("stderr missing %s: %s", test.code, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Errorf("usage error wrote a document: %s", stdout.String())
			}
		})
	}
	t.Run("unknown format", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := execute(context.Background(), []string{"diff", "--format", "xml", valid, valid}, &stdout, &stderr, diffDependencies())
		if code != ExitUsageError || !strings.Contains(stderr.String(), "SCD-0001") {
			t.Fatalf("exit = %d; stderr=%s", code, stderr.String())
		}
	})
}

func TestDiffArgCount(t *testing.T) {
	for _, args := range [][]string{
		{"diff"},
		{"diff", "one.json"},
		{"diff", "one.json", "two.json", "three.json"},
	} {
		var stdout, stderr bytes.Buffer
		if code := execute(context.Background(), args, &stdout, &stderr, diffDependencies()); code != ExitUsageError {
			t.Errorf("args %v: exit = %d, want %d; stderr=%s", args, code, ExitUsageError, stderr.String())
		}
	}
}

func TestDiffHelp(t *testing.T) {
	for _, args := range [][]string{{"diff", "--help"}, {"help", "diff"}} {
		var stdout, stderr bytes.Buffer
		if code := execute(context.Background(), args, &stdout, &stderr, diffDependencies()); code != ExitOK {
			t.Fatalf("args %v: exit = %d, want %d; stderr=%s", args, code, ExitOK, stderr.String())
		}
		for _, want := range []string{"diff OLD.json NEW.json", "--format", "--fail-on-regression"} {
			if !strings.Contains(stdout.String(), want) {
				t.Errorf("help missing %q:\n%s", want, stdout.String())
			}
		}
	}
}
