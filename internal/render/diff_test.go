package render

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/HarnageaGabriel/scadenza/internal/diff"
	"github.com/HarnageaGabriel/scadenza/internal/owner"
)

func sampleDiffResult() diff.Result {
	yes := true
	old := diff.Certificate{
		Fingerprint:       strings.Repeat("a", 64),
		Names:             []string{"example.com"},
		Public:            &yes,
		CorrelationMethod: "sha256",
		Renewal:           diff.RenewalSummary{Mode: "automatic", Health: "healthy"},
	}
	updated := old
	updated.Renewal = diff.RenewalSummary{Mode: "manual", Health: "degraded"}
	return diff.Result{
		SchemaVersion:  diff.SchemaVersion,
		GeneratedAt:    time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC),
		OldGeneratedAt: time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
		NewGeneratedAt: time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC),
		Summary:        diff.Summary{Added: 1, Removed: 1, Changed: 1, FindingsAdded: 1, FindingsResolved: 1, Regressions: 2},
		Added: []diff.Certificate{{
			Fingerprint: strings.Repeat("b", 64),
			Names:       []string{"new.example.com\nADDED"},
			Renewal:     diff.RenewalSummary{Mode: "manual", Health: "healthy"},
		}},
		Removed: []diff.Certificate{{
			Fingerprint: strings.Repeat("c", 64),
			Names:       []string{"old.example.com"},
			Renewal:     diff.RenewalSummary{Mode: "automatic", Health: "healthy"},
		}},
		Changed: []diff.Changed{{Fingerprint: old.Fingerprint, Old: old, New: updated}},
		FindingsAdded: []diff.Finding{
			{Kind: "live_only", Fingerprint: strings.Repeat("b", 64), Names: []string{"new.example.com"}, Detail: "live only"},
		},
		FindingsResolved: []diff.Finding{
			{Kind: "ct_only", Fingerprint: strings.Repeat("c", 64), Names: []string{"old.example.com"}, Detail: "ct only"},
		},
		Regressions: []diff.Regression{
			{Kind: diff.RegressionRenewalMode, Fingerprint: old.Fingerprint, Names: []string{"example.com"}, Detail: "renewal mode changed from automatic to manual"},
			{Kind: diff.RegressionNewFinding, Fingerprint: strings.Repeat("b", 64), Names: []string{"new.example.com"}, Detail: "new finding live_only: live only"},
		},
		Coverage: diff.Coverage{
			OldRatio: 1, NewRatio: 0.5, CoverageDecreased: true,
			ChangedSources: []diff.SourceChange{{Name: "tls", Old: "ok", New: "failed"}},
		},
	}
}

func TestDiffTable(t *testing.T) {
	var buffer bytes.Buffer
	if err := Diff(&buffer, "table", sampleDiffResult()); err != nil {
		t.Fatal(err)
	}
	output := buffer.String()
	for _, want := range []string{
		"DIFF old_generated_at=2026-12-26T12:00:00Z new_generated_at=2026-12-27T12:00:00Z",
		"ADDED",
		"REMOVED",
		"CHANGED",
		"renewal.mode",
		"FINDINGS ADDED",
		"FINDINGS RESOLVED",
		"REGRESSIONS",
		"COVERAGE decreased old_ratio=100.00% new_ratio=50.00% sources=tls:ok->failed",
		"SUMMARY added=1 removed=1 changed=1 regressions=2",
		"aaaaaaaaaaaa…",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("table missing %q:\n%s", want, output)
		}
	}
	if !strings.Contains(output, "new.example.com ADDED") {
		t.Errorf("hostile newline was not sanitized:\n%s", output)
	}
	if strings.Contains(output, "new.example.com\nADDED") {
		t.Errorf("table cell carries a raw newline:\n%s", output)
	}
}

func TestDiffTableSanitizesHostileCells(t *testing.T) {
	const escape = "\x1b[31m"
	result := diff.Result{
		SchemaVersion: diff.SchemaVersion,
		Summary:       diff.Summary{Added: 1, FindingsAdded: 1, Regressions: 1},
		Added: []diff.Certificate{{
			Fingerprint: strings.Repeat("a", 64),
			Names:       []string{"evil.example.com\nADDED\t" + escape + "name"},
			Owners:      []owner.Owner{{Value: "team\nweb" + escape, Source: owner.SourceLabel, Location: "cluster"}},
			Renewal:     diff.RenewalSummary{Mode: "automatic", Health: "healthy"},
		}},
		FindingsAdded: []diff.Finding{{
			Kind: "live_only", Fingerprint: strings.Repeat("a", 64), Names: []string{"evil.example.com"},
			Detail: "detail" + escape + "\nFAKE finding",
		}},
		Regressions: []diff.Regression{{
			Kind: diff.RegressionNewFinding, Fingerprint: strings.Repeat("a", 64), Names: []string{"evil.example.com"},
			Detail: "regression" + escape + "\nFAKE regression",
		}},
	}
	var buffer bytes.Buffer
	if err := Diff(&buffer, "table", result); err != nil {
		t.Fatal(err)
	}
	output := buffer.String()
	if strings.Contains(output, escape) {
		t.Errorf("table carries a raw escape: %q", output)
	}
	for _, want := range []string{
		"evil.example.com ADDED [31mname",
		"team web[31m (label)",
		"detail[31m FAKE finding",
		"regression[31m FAKE regression",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("table missing sanitized %q:\n%s", want, output)
		}
	}
	for _, line := range strings.Split(output, "\n") {
		if line == "FAKE finding" || line == "FAKE regression" {
			t.Errorf("hostile newline forged a row: %q", line)
		}
	}
}

func TestDiffTableOmitsEmptySections(t *testing.T) {
	var buffer bytes.Buffer
	result := sampleDiffResult()
	result.Added = nil
	result.Removed = nil
	result.Changed = nil
	result.FindingsAdded = nil
	result.FindingsResolved = nil
	result.Regressions = nil
	result.Coverage.CoverageDecreased = false
	if err := Diff(&buffer, "table", result); err != nil {
		t.Fatal(err)
	}
	output := buffer.String()
	for _, section := range []string{"ADDED", "REMOVED", "CHANGED", "FINDINGS ADDED", "FINDINGS RESOLVED", "REGRESSIONS", "COVERAGE"} {
		for _, line := range strings.Split(output, "\n") {
			if line == section {
				t.Errorf("empty section %q was printed:\n%s", section, output)
			}
		}
	}
}

func TestDiffJSON(t *testing.T) {
	var buffer bytes.Buffer
	if err := Diff(&buffer, "json", sampleDiffResult()); err != nil {
		t.Fatal(err)
	}
	var decoded diff.Result
	if err := json.Unmarshal(buffer.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.SchemaVersion != diff.SchemaVersion || len(decoded.Added) != 1 || len(decoded.Regressions) != 2 {
		t.Fatalf("decoded = %+v", decoded)
	}
	if !decoded.Coverage.CoverageDecreased || len(decoded.Coverage.ChangedSources) != 1 {
		t.Fatalf("coverage = %+v", decoded.Coverage)
	}

	var empty bytes.Buffer
	if err := Diff(&empty, "json", diff.Result{SchemaVersion: diff.SchemaVersion}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"added":[]`, `"removed":[]`, `"changed":[]`, `"findings_added":[]`, `"findings_resolved":[]`, `"regressions":[]`, `"changed_sources":[]`} {
		if !strings.Contains(empty.String(), want) {
			t.Errorf("JSON missing %s: %s", want, empty.String())
		}
	}
}

func TestDiffUnsupportedFormat(t *testing.T) {
	var buffer bytes.Buffer
	if err := Diff(&buffer, "csv", diff.Result{}); err == nil {
		t.Fatal("unsupported format was accepted")
	}
}
