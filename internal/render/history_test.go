package render

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/HarnageaGabriel/scadenza/internal/history"
)

func historyDocument(regular *bool) history.Document {
	return history.Document{
		SchemaVersion: history.SchemaVersion,
		GeneratedAt:   time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC),
		Domain:        "example.com",
		SourceDepth:   history.SourceDepthUnexpiredOnly,
		SourcesUsed:   []string{"certspotter"},
		Groups: []history.Group{{
			Names:               []string{"example.com", "www.example.com"},
			Issuers:             []string{"CN=Example Root"},
			Renewals:            2,
			FirstNotBefore:      time.Date(2025, 11, 15, 0, 0, 0, 0, time.UTC),
			LastNotBefore:       time.Date(2026, 1, 14, 0, 0, 0, 0, time.UTC),
			CurrentLifetimeDays: 90,
			IntervalsDays:       []int{60},
			MedianIntervalDays:  60,
			Regular:             regular,
		}},
		Truncated: true,
	}
}

func TestHistoryTable(t *testing.T) {
	yes := true
	var output bytes.Buffer
	if err := History(&output, "table", historyDocument(&yes)); err != nil {
		t.Fatal(err)
	}
	table := output.String()
	for _, want := range []string{
		"HISTORY domain=example.com sources=certspotter depth=unexpired-only\n",
		"NAMES",
		"RENEWALS",
		"FIRST ISSUED",
		"LAST ISSUED",
		"LIFETIME",
		"MEDIAN DAYS",
		"REGULAR",
		"ISSUERS",
		"example.com, www.example.com",
		"2025-11-15",
		"2026-01-14",
		"yes",
		"CN=Example Root",
		"NOTE older renewals are not visible with this source; use --source crtsh --expired",
		"TRUNCATED",
	} {
		if !strings.Contains(table, want) {
			t.Errorf("table missing %q:\n%s", want, table)
		}
	}
}

func TestHistoryTableRegularAndSanitizedCells(t *testing.T) {
	document := historyDocument(nil)
	document.SourceDepth = history.SourceDepthIncludesExpired
	document.Groups[0].Issuers = []string{"CN=Evil\x1b[31m"}
	var output bytes.Buffer
	if err := History(&output, "table", document); err != nil {
		t.Fatal(err)
	}
	table := output.String()
	if strings.Contains(table, "\x1b") {
		t.Fatalf("table carries an escape: %q", table)
	}
	if strings.Contains(table, "NOTE") {
		t.Fatalf("includes-expired table carries the unexpired note:\n%s", table)
	}
	if !strings.Contains(table, "CN=Evil[31m") {
		t.Fatalf("issuer not rendered: %s", table)
	}
}

func TestHistoryJSON(t *testing.T) {
	var output bytes.Buffer
	if err := History(&output, "json", history.Document{}); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"sources_used", "groups", "diagnostics", "intervals_days", "names", "issuers"} {
		if strings.Contains(output.String(), `"`+field+`":null`) {
			t.Fatalf("JSON contains null %s: %s", field, output.String())
		}
	}
	if strings.Contains(output.String(), `"regular"`) {
		t.Fatalf("JSON includes an omitted regular: %s", output.String())
	}
}

func TestHistoryUnsupportedFormat(t *testing.T) {
	if err := History(&bytes.Buffer{}, "csv", history.Document{}); err == nil {
		t.Fatal("expected format error")
	}
}
