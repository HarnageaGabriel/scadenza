package history

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"testing"
	"time"

	"github.com/HarnageaGabriel/scadenza/internal/ct"
	"github.com/HarnageaGabriel/scadenza/internal/diag"
)

func at(value string) time.Time {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		panic(err)
	}
	return parsed
}

func record(names []string, notBefore time.Time, days int, issuer, serial, fingerprint string) ct.Certificate {
	return ct.Certificate{
		Fingerprint:  fingerprint,
		Serial:       serial,
		SubjectNames: names,
		Issuer:       issuer,
		NotBefore:    notBefore,
		NotAfter:     notBefore.Add(time.Duration(days) * 24 * time.Hour),
	}
}

func TestGroupingAndNameNormalisation(t *testing.T) {
	now := at("2026-06-01T00:00:00Z")
	records := []ct.Certificate{
		record([]string{"B.example.com", "a.example.com."}, at("2026-01-01T00:00:00Z"), 90, "CN=CA", "1", "f1"),
		record([]string{"a.example.com", "b.example.com"}, at("2026-02-01T00:00:00Z"), 90, "CN=CA2", "2", "f2"),
		record([]string{"example.com"}, at("2026-01-15T00:00:00Z"), 90, "CN=CA", "3", "f3"),
	}
	document := Build(records, Options{Domain: "example.com", SourcesUsed: []string{"crtsh"}}, now)
	if len(document.Groups) != 2 {
		t.Fatalf("groups = %+v, want 2 groups", document.Groups)
	}
	first := document.Groups[0]
	if !reflect.DeepEqual(first.Names, []string{"a.example.com", "b.example.com"}) {
		t.Fatalf("names = %v", first.Names)
	}
	if !reflect.DeepEqual(first.Issuers, []string{"CN=CA", "CN=CA2"}) {
		t.Fatalf("issuers = %v", first.Issuers)
	}
	if first.Issuances != 2 || !reflect.DeepEqual(first.IntervalsDays, []int{31}) {
		t.Fatalf("group = %+v", first)
	}
	if !first.FirstNotBefore.Equal(at("2026-01-01T00:00:00Z")) || !first.LastNotBefore.Equal(at("2026-02-01T00:00:00Z")) {
		t.Fatalf("first/last = %v / %v", first.FirstNotBefore, first.LastNotBefore)
	}
	if !reflect.DeepEqual(document.Groups[1].Names, []string{"example.com"}) {
		t.Fatalf("second names = %v", document.Groups[1].Names)
	}
}

func TestDedupAndCollapseWindow(t *testing.T) {
	now := at("2026-04-01T00:00:00Z")
	records := []ct.Certificate{
		record([]string{"example.com"}, at("2026-01-01T00:00:00Z"), 90, "CN=CA", "0a", "p1"),
		record([]string{"example.com"}, at("2026-01-01T00:00:00Z"), 90, "CN=CA", "0a", "p2"),
		record([]string{"example.com"}, at("2026-02-15T00:00:00Z"), 90, "CN=CA", "0a", "p2b"),
		record([]string{"example.com"}, at("2026-01-01T00:00:00Z"), 90, "CN=CA", "", "p3"),
		record([]string{"example.com"}, at("2026-01-01T00:00:00Z"), 90, "CN=CA", "", "p4"),
		record([]string{"example.com"}, at("2026-03-02T00:00:00Z"), 90, "CN=CA", "0b", "p5"),
		record([]string{"example.com"}, at("2026-03-02T12:00:00Z"), 90, "CN=CA", "0c", "p6"),
	}
	document := Build(records, Options{Domain: "example.com", SourcesUsed: []string{"certspotter"}}, now)
	if len(document.Groups) != 1 {
		t.Fatalf("groups = %+v", document.Groups)
	}
	group := document.Groups[0]
	if group.Issuances != 2 {
		t.Fatalf("issuances = %d, want 2", group.Issuances)
	}
	if !reflect.DeepEqual(group.IntervalsDays, []int{60}) || group.MedianIntervalDays != 60 {
		t.Fatalf("intervals = %v median = %d", group.IntervalsDays, group.MedianIntervalDays)
	}
	if !group.FirstNotBefore.Equal(at("2026-01-01T00:00:00Z")) || !group.LastNotBefore.Equal(at("2026-03-02T00:00:00Z")) {
		t.Fatalf("first/last = %v / %v", group.FirstNotBefore, group.LastNotBefore)
	}
	if group.CurrentLifetimeDays != 90 {
		t.Fatalf("current_lifetime_days = %d", group.CurrentLifetimeDays)
	}
	if group.Regular == nil || !*group.Regular {
		t.Fatalf("regular = %v, want true (ADR 0011 path B)", group.Regular)
	}
}

func TestLaterRecordInFinalRoundWins(t *testing.T) {
	now := at("2026-02-25T00:00:00Z")
	records := []ct.Certificate{
		record([]string{"example.com"}, at("2026-01-01T00:00:00Z"), 90, "CN=CA", "1", "f1"),
		record([]string{"example.com"}, at("2026-02-15T00:00:00Z"), 90, "CN=CA", "2", "f2"),
		record([]string{"example.com"}, at("2026-02-15T12:00:00Z"), 45, "CN=CA", "3", "f3"),
	}
	document := Build(records, Options{Domain: "example.com", SourcesUsed: []string{"crtsh"}}, now)
	group := document.Groups[0]
	if group.Issuances != 2 || !reflect.DeepEqual(group.IntervalsDays, []int{45}) || group.MedianIntervalDays != 45 {
		t.Fatalf("group = %+v", group)
	}
	if !group.LastNotBefore.Equal(at("2026-02-15T00:00:00Z")) {
		t.Fatalf("last_not_before = %v", group.LastNotBefore)
	}
	if group.CurrentLifetimeDays != 45 {
		t.Fatalf("current_lifetime_days = %d, want 45", group.CurrentLifetimeDays)
	}
	if group.Regular == nil || *group.Regular {
		t.Fatalf("regular = %v, want false (later lifetime must feed the cadence check)", group.Regular)
	}
}

func TestIntervalsMedianAndIrregularCadence(t *testing.T) {
	now := at("2026-06-01T00:00:00Z")
	records := []ct.Certificate{
		record([]string{"example.com"}, at("2026-01-01T00:00:00Z"), 90, "CN=CA", "1", "f1"),
		record([]string{"example.com"}, at("2026-01-31T00:00:00Z"), 90, "CN=CA", "2", "f2"),
		record([]string{"example.com"}, at("2026-04-01T00:00:00Z"), 90, "CN=CA", "3", "f3"),
		record([]string{"example.com"}, at("2026-04-21T00:00:00Z"), 90, "CN=CA", "4", "f4"),
	}
	document := Build(records, Options{Domain: "example.com", SourcesUsed: []string{"crtsh"}, IncludeExpired: true}, now)
	group := document.Groups[0]
	if !reflect.DeepEqual(group.IntervalsDays, []int{30, 60, 20}) {
		t.Fatalf("intervals = %v", group.IntervalsDays)
	}
	if group.MedianIntervalDays != 30 {
		t.Fatalf("median = %d", group.MedianIntervalDays)
	}
	if group.Regular == nil || *group.Regular {
		t.Fatalf("regular = %v, want false", group.Regular)
	}
}

func TestRegularPathAAndPathBFalse(t *testing.T) {
	now := at("2026-06-01T00:00:00Z")
	pathA := []ct.Certificate{
		record([]string{"example.com"}, at("2025-10-03T00:00:00Z"), 90, "CN=CA", "1", "f1"),
		record([]string{"example.com"}, at("2025-12-02T00:00:00Z"), 90, "CN=CA", "2", "f2"),
		record([]string{"example.com"}, at("2026-01-31T00:00:00Z"), 90, "CN=CA", "3", "f3"),
		record([]string{"example.com"}, at("2026-04-01T00:00:00Z"), 90, "CN=CA", "4", "f4"),
	}
	document := Build(pathA, Options{Domain: "example.com", SourcesUsed: []string{"crtsh"}}, now)
	group := document.Groups[0]
	if !reflect.DeepEqual(group.IntervalsDays, []int{60, 60, 60}) || group.MedianIntervalDays != 60 {
		t.Fatalf("group = %+v", group)
	}
	if group.Regular == nil || !*group.Regular {
		t.Fatalf("regular = %v, want true (ADR 0011 path A)", group.Regular)
	}

	pathBFalse := []ct.Certificate{
		record([]string{"example.com"}, at("2026-03-01T00:00:00Z"), 90, "CN=CA", "1", "f1"),
		record([]string{"example.com"}, at("2026-03-31T00:00:00Z"), 90, "CN=CA", "2", "f2"),
	}
	document = Build(pathBFalse, Options{Domain: "example.com", SourcesUsed: []string{"crtsh"}}, now)
	group = document.Groups[0]
	if group.Regular == nil || *group.Regular {
		t.Fatalf("regular = %v, want false (interval below 50%% of lifetime)", group.Regular)
	}
}

func TestFewerThanTwoIssuancesOmitsRegular(t *testing.T) {
	now := at("2026-06-01T00:00:00Z")
	records := []ct.Certificate{
		record([]string{"example.com"}, at("2026-05-01T00:00:00Z"), 90, "CN=CA", "1", "f1"),
	}
	document := Build(records, Options{Domain: "example.com", SourcesUsed: []string{"certspotter"}}, now)
	group := document.Groups[0]
	if group.Issuances != 1 {
		t.Fatalf("issuances = %d", group.Issuances)
	}
	if group.Regular != nil {
		t.Fatalf("regular = %v, want omitted", *group.Regular)
	}
	if len(group.IntervalsDays) != 0 || group.MedianIntervalDays != 0 {
		t.Fatalf("intervals = %v median = %d", group.IntervalsDays, group.MedianIntervalDays)
	}
}

func TestSourceDepth(t *testing.T) {
	now := at("2026-06-01T00:00:00Z")
	cases := []struct {
		name string
		opts Options
		want string
	}{
		{"certspotter ignores expired flag", Options{SourcesUsed: []string{"certspotter"}, IncludeExpired: true}, SourceDepthUnexpiredOnly},
		{"crtsh without expired", Options{SourcesUsed: []string{"crtsh"}, IncludeExpired: false}, SourceDepthUnexpiredOnly},
		{"crtsh with expired", Options{SourcesUsed: []string{"crtsh"}, IncludeExpired: true}, SourceDepthIncludesExpired},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := Build(nil, test.opts, now).SourceDepth; got != test.want {
				t.Fatalf("source_depth = %q, want %q", got, test.want)
			}
		})
	}
}

func TestGroupOrdering(t *testing.T) {
	now := at("2026-06-01T00:00:00Z")
	records := []ct.Certificate{
		record([]string{"z.example.com"}, at("2026-02-01T00:00:00Z"), 90, "CN=CA", "1", "f1"),
		record([]string{"a.example.com"}, at("2026-01-01T00:00:00Z"), 90, "CN=CA", "2", "f2"),
		record([]string{"m.example.com"}, at("2026-02-01T00:00:00Z"), 90, "CN=CA", "3", "f3"),
	}
	document := Build(records, Options{Domain: "example.com", SourcesUsed: []string{"crtsh"}}, now)
	var names []string
	for _, group := range document.Groups {
		names = append(names, group.Names[0])
	}
	want := []string{"m.example.com", "z.example.com", "a.example.com"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("order = %v, want %v", names, want)
	}
}

func TestDocumentValidatesAgainstSchema(t *testing.T) {
	now := at("2026-06-01T00:00:00Z")
	records := []ct.Certificate{
		record([]string{"example.com"}, at("2025-10-03T00:00:00Z"), 90, "CN=CA", "1", "f1"),
		record([]string{"example.com"}, at("2025-12-02T00:00:00Z"), 90, "CN=CA", "2", "f2"),
		record([]string{"example.com"}, at("2026-01-31T00:00:00Z"), 90, "CN=CA", "3", "f3"),
		record([]string{"example.com"}, at("2026-04-01T00:00:00Z"), 90, "CN=CA", "4", "f4"),
		record([]string{"single.example.com"}, at("2026-04-01T00:00:00Z"), 90, "CN=CA", "5", "f5"),
	}
	document := Build(records, Options{
		Domain:         "example.com",
		SourcesUsed:    []string{"certspotter"},
		IncludeExpired: false,
		Truncated:      true,
		Diagnostics:    []diag.Diagnostic{{Code: "SCD-0005", Slug: "no-certificates-found", Severity: diag.SeverityInfo, Summary: "s", Explanation: "e", Remediation: "r"}},
	}, now)
	output, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var decoded any
	if err := json.Unmarshal(output, &decoded); err != nil {
		t.Fatal(err)
	}
	schema := loadSchema(t, filepath.Join("..", "..", "docs", "schema", "history-v1.schema.json"))
	validateAgainstSchema(t, "$", schema, decoded)
}

func loadSchema(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	return schema
}

// The validator below mirrors internal/cli/contract_test.go and implements the
// JSON Schema keywords the published schemas use.

func validateAgainstSchema(t *testing.T, path string, schema map[string]any, value any) {
	t.Helper()
	if schema == nil {
		return
	}
	if enum, ok := schema["enum"].([]any); ok && !containsValue(enum, value) {
		t.Errorf("%s: %v is not one of %v", path, value, enum)
	}
	if constant, ok := schema["const"]; ok && !valuesEqual(constant, value) {
		t.Errorf("%s: %v != const %v", path, value, constant)
	}
	if kinds, ok := schema["type"]; ok && !matchesType(kinds, value) {
		t.Errorf("%s: %v does not match type %v", path, value, kinds)
	}
	switch typed := value.(type) {
	case map[string]any:
		properties, _ := schema["properties"].(map[string]any)
		for _, name := range asStrings(schema["required"]) {
			if _, ok := typed[name]; !ok {
				t.Errorf("%s: missing required property %q", path, name)
			}
		}
		if additional, ok := schema["additionalProperties"].(bool); ok && !additional {
			for name := range typed {
				if _, declared := properties[name]; !declared {
					t.Errorf("%s: undeclared property %q", path, name)
				}
			}
		}
		for name, child := range typed {
			if childSchema, ok := properties[name].(map[string]any); ok {
				validateAgainstSchema(t, path+"."+name, childSchema, child)
			}
		}
	case []any:
		if itemSchema, ok := schema["items"].(map[string]any); ok {
			for index, item := range typed {
				validateAgainstSchema(t, fmt.Sprintf("%s[%d]", path, index), itemSchema, item)
			}
		}
	case string:
		if pattern, ok := schema["pattern"].(string); ok && !matchesPattern(pattern, typed) {
			t.Errorf("%s: %q does not match %q", path, typed, pattern)
		}
		if minimum, ok := numberKeyword(schema, "minLength"); ok && float64(len(typed)) < minimum {
			t.Errorf("%s: %q is shorter than %v", path, typed, minimum)
		}
	case float64:
		if minimum, ok := numberKeyword(schema, "minimum"); ok && typed < minimum {
			t.Errorf("%s: %v < minimum %v", path, typed, minimum)
		}
		if maximum, ok := numberKeyword(schema, "maximum"); ok && typed > maximum {
			t.Errorf("%s: %v > maximum %v", path, typed, maximum)
		}
	}
}

func matchesType(kinds any, value any) bool {
	for _, kind := range asStrings(kinds) {
		switch kind {
		case "object":
			if _, ok := value.(map[string]any); ok {
				return true
			}
		case "array":
			if _, ok := value.([]any); ok {
				return true
			}
		case "string":
			if _, ok := value.(string); ok {
				return true
			}
		case "boolean":
			if _, ok := value.(bool); ok {
				return true
			}
		case "number":
			if _, ok := value.(float64); ok {
				return true
			}
		case "integer":
			if number, ok := value.(float64); ok && number == float64(int64(number)) {
				return true
			}
		case "null":
			if value == nil {
				return true
			}
		}
	}
	return false
}

func asStrings(value any) []string {
	switch typed := value.(type) {
	case string:
		return []string{typed}
	case []any:
		result := make([]string, 0, len(typed))
		for _, item := range typed {
			if text, ok := item.(string); ok {
				result = append(result, text)
			}
		}
		return result
	}
	return nil
}

func containsValue(values []any, value any) bool {
	for _, candidate := range values {
		if valuesEqual(candidate, value) {
			return true
		}
	}
	return false
}

func valuesEqual(left, right any) bool {
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && string(leftJSON) == string(rightJSON)
}

func numberKeyword(schema map[string]any, name string) (float64, bool) {
	value, ok := schema[name].(float64)
	return value, ok
}

func matchesPattern(pattern, value string) bool {
	ok, err := regexp.MatchString(pattern, value)
	if err != nil {
		return true
	}
	return ok
}
