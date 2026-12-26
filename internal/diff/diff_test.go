package diff

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/HarnageaGabriel/scadenza/internal/inventory"
	"github.com/HarnageaGabriel/scadenza/internal/owner"
	"github.com/HarnageaGabriel/scadenza/internal/renewal"
)

var fixedNow = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

func fingerprint(ch byte) string {
	return strings.Repeat(string(ch), 64)
}

func boolPtr(value bool) *bool {
	return &value
}

func scanCert(ch byte, mode renewal.Mode, health renewal.Health) inventory.Certificate {
	return inventory.Certificate{
		Fingerprint:       fingerprint(ch),
		Names:             []string{string(ch) + ".example.com"},
		Public:            boolPtr(true),
		CorrelationMethod: inventory.CorrelationSHA256,
		Owners:            []owner.Owner{{Value: "team-web", Source: owner.SourceLabel, Location: "cluster"}},
		Renewal:           renewal.Classification{Mode: mode, Health: health},
	}
}

func scanDoc(generated time.Time, certificates []inventory.Certificate, findings []inventory.Finding, coverage inventory.Coverage) ScanDocument {
	return ScanDocument{
		SchemaVersion: "scadenza.scan/v1",
		GeneratedAt:   generated,
		Certificates:  certificates,
		Findings:      findings,
		Coverage:      coverage,
	}
}

func TestDecode(t *testing.T) {
	if _, err := Decode([]byte(`{"schema_version":"scadenza.scan/v2"}`)); err == nil || !strings.Contains(err.Error(), "schema_version") {
		t.Fatalf("schema mismatch err = %v", err)
	}
	if _, err := Decode([]byte(`{`)); err == nil {
		t.Fatal("malformed JSON accepted")
	}
	document, err := Decode([]byte(`{"schema_version":"scadenza.scan/v1","generated_at":"2026-01-01T00:00:00Z","unknown_field":1,"certificates":[],"findings":[],"coverage":{"ratio":1}}`))
	if err != nil {
		t.Fatal(err)
	}
	if document.SchemaVersion != "scadenza.scan/v1" || !document.GeneratedAt.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("decoded = %+v", document)
	}
}

func TestDecodeRejectsIncompleteDocuments(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"missing certificates", `{"schema_version":"scadenza.scan/v1","findings":[],"coverage":{}}`},
		{"null certificates", `{"schema_version":"scadenza.scan/v1","certificates":null,"findings":[],"coverage":{}}`},
		{"missing findings", `{"schema_version":"scadenza.scan/v1","certificates":[],"coverage":{}}`},
		{"null findings", `{"schema_version":"scadenza.scan/v1","certificates":[],"findings":null,"coverage":{}}`},
		{"missing coverage", `{"schema_version":"scadenza.scan/v1","certificates":[],"findings":[]}`},
		{"null coverage", `{"schema_version":"scadenza.scan/v1","certificates":[],"findings":[],"coverage":null}`},
		{"null certificate element", `{"schema_version":"scadenza.scan/v1","certificates":[null],"findings":[],"coverage":{}}`},
		{"null finding element", `{"schema_version":"scadenza.scan/v1","certificates":[],"findings":[null],"coverage":{}}`},
		{"null source element", `{"schema_version":"scadenza.scan/v1","certificates":[],"findings":[],"coverage":{"sources":[null]}}`},
		{"certificate without fingerprint", `{"schema_version":"scadenza.scan/v1","certificates":[{}],"findings":[],"coverage":{}}`},
		{"duplicate fingerprint", `{"schema_version":"scadenza.scan/v1","certificates":[{"fingerprint_sha256":"` + fingerprint('a') + `"},{"fingerprint_sha256":"` + fingerprint('a') + `"}],"findings":[],"coverage":{}}`},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if _, err := Decode([]byte(test.body)); err == nil {
				t.Fatal("incomplete document accepted")
			}
		})
	}
	document, err := Decode([]byte(`{"schema_version":"scadenza.scan/v1","generated_at":"2026-01-01T00:00:00Z","certificates":[],"findings":[],"coverage":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(document.Certificates) != 0 || len(document.Findings) != 0 {
		t.Fatalf("minimal document = %+v", document)
	}
}

func TestCompareCertificates(t *testing.T) {
	oldTime := fixedNow.Add(-24 * time.Hour)
	unchanged := scanCert('1', renewal.ModeAutomatic, renewal.HealthHealthy)
	unchangedOld := unchanged
	unchangedOld.Names = []string{"other.example.com"}
	ownersChangedOld := scanCert('c', renewal.ModeAutomatic, renewal.HealthHealthy)
	ownersChangedNew := ownersChangedOld
	ownersChangedNew.Owners = []owner.Owner{{Value: "team-db", Source: owner.SourceLabel, Location: "cluster"}}
	publicChangedOld := scanCert('e', renewal.ModeAutomatic, renewal.HealthHealthy)
	publicChangedNew := publicChangedOld
	publicChangedNew.Public = nil
	correlationChangedOld := scanCert('f', renewal.ModeAutomatic, renewal.HealthHealthy)
	correlationChangedNew := correlationChangedOld
	correlationChangedNew.CorrelationMethod = inventory.CorrelationIssuerSerial
	modeChangedOld := scanCert('b', renewal.ModeAutomatic, renewal.HealthHealthy)
	modeChangedNew := modeChangedOld
	modeChangedNew.Renewal.Mode = renewal.ModeManual
	modeChangedNew.Renewal.Health = renewal.HealthUnknown

	old := scanDoc(oldTime, []inventory.Certificate{
		scanCert('9', renewal.ModeUnknown, renewal.HealthUnknown),
		unchangedOld, ownersChangedOld, publicChangedOld, correlationChangedOld, modeChangedOld,
	}, nil, inventory.Coverage{})
	fresh := scanDoc(fixedNow, []inventory.Certificate{
		modeChangedNew, scanCert('a', renewal.ModeAutomatic, renewal.HealthHealthy),
		correlationChangedNew, publicChangedNew, ownersChangedNew, unchanged,
	}, nil, inventory.Coverage{})

	result := Compare(old, fresh, fixedNow)

	if result.SchemaVersion != SchemaVersion {
		t.Fatalf("schema_version = %q", result.SchemaVersion)
	}
	if !result.GeneratedAt.Equal(fixedNow) || !result.OldGeneratedAt.Equal(oldTime) || !result.NewGeneratedAt.Equal(fixedNow) {
		t.Fatalf("generated_at = %v %v %v", result.GeneratedAt, result.OldGeneratedAt, result.NewGeneratedAt)
	}
	if got := result.Summary; got.Added != 1 || got.Removed != 1 || got.Changed != 4 {
		t.Fatalf("summary = %+v", got)
	}
	if len(result.Added) != 1 || result.Added[0].Fingerprint != fingerprint('a') {
		t.Fatalf("added = %+v", result.Added)
	}
	if len(result.Removed) != 1 || result.Removed[0].Fingerprint != fingerprint('9') {
		t.Fatalf("removed = %+v", result.Removed)
	}
	wantChanged := []string{fingerprint('b'), fingerprint('c'), fingerprint('e'), fingerprint('f')}
	if len(result.Changed) != len(wantChanged) {
		t.Fatalf("changed = %+v", result.Changed)
	}
	for index, want := range wantChanged {
		if result.Changed[index].Fingerprint != want {
			t.Fatalf("changed[%d] = %s, want %s", index, result.Changed[index].Fingerprint, want)
		}
	}
	if result.Changed[0].Old.Renewal.Mode != "automatic" || result.Changed[0].New.Renewal.Mode != "manual" {
		t.Fatalf("mode change not recorded: %+v", result.Changed[0])
	}
	if result.Changed[1].Old.Owners[0].Value != "team-web" || result.Changed[1].New.Owners[0].Value != "team-db" {
		t.Fatalf("owners change not recorded: %+v", result.Changed[1])
	}
	if result.Changed[2].New.Public != nil || result.Changed[2].Old.Public == nil {
		t.Fatalf("public change not recorded: %+v", result.Changed[2])
	}
	if result.Changed[3].New.CorrelationMethod != inventory.CorrelationIssuerSerial {
		t.Fatalf("correlation change not recorded: %+v", result.Changed[3])
	}
}

func TestCompareFindingsByKey(t *testing.T) {
	shared := inventory.Finding{Kind: "live_only", Fingerprint: fingerprint('a'), Names: []string{"a.example.com"}, Detail: "still here"}
	added := inventory.Finding{Kind: "exceeds-100d", Fingerprint: fingerprint('b'), Names: []string{"b.example.com"}, Detail: "new"}
	resolved := inventory.Finding{Kind: "ct_only", Fingerprint: fingerprint('c'), Names: []string{"c.example.com"}, Detail: "gone"}
	detailChangedOld := inventory.Finding{Kind: "live_only", Fingerprint: fingerprint('d'), Names: []string{"d.example.com"}, Detail: "old detail"}
	detailChangedNew := detailChangedOld
	detailChangedNew.Detail = "new detail"

	old := scanDoc(fixedNow, nil, []inventory.Finding{shared, resolved, detailChangedOld}, inventory.Coverage{})
	fresh := scanDoc(fixedNow, nil, []inventory.Finding{shared, added, added, detailChangedNew}, inventory.Coverage{})

	result := Compare(old, fresh, fixedNow)

	if result.Summary.FindingsAdded != 2 || result.Summary.FindingsResolved != 2 {
		t.Fatalf("summary = %+v", result.Summary)
	}
	if len(result.FindingsAdded) != 2 ||
		result.FindingsAdded[0].Fingerprint != fingerprint('b') ||
		result.FindingsAdded[1].Fingerprint != fingerprint('d') {
		t.Fatalf("findings_added = %+v", result.FindingsAdded)
	}
	if len(result.FindingsResolved) != 2 ||
		result.FindingsResolved[0].Fingerprint != fingerprint('c') ||
		result.FindingsResolved[1].Fingerprint != fingerprint('d') {
		t.Fatalf("findings_resolved = %+v", result.FindingsResolved)
	}
}

func TestCompareRegressionRules(t *testing.T) {
	automaticHealthy := scanCert('a', renewal.ModeAutomatic, renewal.HealthHealthy)
	automaticHealthyB := scanCert('b', renewal.ModeAutomatic, renewal.HealthHealthy)
	toManual := automaticHealthy
	toManual.Renewal.Mode = renewal.ModeManual
	toUnknown := automaticHealthyB
	toUnknown.Renewal.Mode = renewal.ModeUnknown
	unknownToManualOld := scanCert('d', renewal.ModeUnknown, renewal.HealthUnknown)
	unknownToManualNew := scanCert('d', renewal.ModeManual, renewal.HealthUnknown)
	degradedText := scanCert('c', renewal.ModeAutomatic, renewal.HealthHealthy)
	degradedNew := degradedText
	degradedNew.Renewal.Health = renewal.HealthDegraded
	configuredText := scanCert('e', renewal.ModeAutomatic, renewal.HealthDegraded)
	configuredNew := configuredText
	configuredNew.Renewal.Health = renewal.HealthConfigured
	unknownHealthText := scanCert('f', renewal.ModeAutomatic, renewal.HealthConfigured)
	unknownHealthNew := unknownHealthText
	unknownHealthNew.Renewal.Health = renewal.HealthUnknown
	betterOld := scanCert('9', renewal.ModeAutomatic, renewal.HealthUnknown)
	betterNew := betterOld
	betterNew.Renewal.Health = renewal.HealthHealthy
	bogusOld := scanCert('8', renewal.ModeAutomatic, renewal.HealthHealthy)
	bogusNew := bogusOld
	bogusNew.Renewal.Health = renewal.Health("bogus")

	newFinding := inventory.Finding{Kind: "renewal-degraded", Fingerprint: fingerprint('1'), Names: []string{"one.example.com"}, Detail: "degraded"}
	informationalFinding := inventory.Finding{Kind: "exceeds-100d", Fingerprint: fingerprint('2'), Names: []string{"two.example.com"}, Detail: "long"}
	manualAdded := scanCert('3', renewal.ModeManual, renewal.HealthUnknown)
	automaticAdded := scanCert('4', renewal.ModeAutomatic, renewal.HealthHealthy)

	old := scanDoc(fixedNow, []inventory.Certificate{
		automaticHealthy, automaticHealthyB, unknownToManualOld, degradedText, configuredText, unknownHealthText, betterOld, bogusOld,
	}, nil, inventory.Coverage{})
	fresh := scanDoc(fixedNow, []inventory.Certificate{
		toManual, toUnknown, unknownToManualNew, degradedNew, configuredNew, unknownHealthNew, betterNew, bogusNew,
		manualAdded, automaticAdded,
	}, []inventory.Finding{newFinding, informationalFinding}, inventory.Coverage{})

	result := Compare(old, fresh, fixedNow)

	want := map[string]bool{
		RegressionNewFinding:             true,
		RegressionRenewalMode:            true,
		RegressionRenewalHealth:          true,
		RegressionManualCertificateAdded: true,
	}
	seen := map[string]bool{}
	for _, regression := range result.Regressions {
		if !want[regression.Kind] {
			t.Fatalf("unexpected regression kind %q", regression.Kind)
		}
		seen[regression.Kind] = true
	}
	for kind := range want {
		if !seen[kind] {
			t.Fatalf("missing regression kind %q (regressions %+v)", kind, result.Regressions)
		}
	}
	// Two mode regressions (a->manual, b->unknown), three health regressions
	// (healthy->degraded, degraded->configured, configured->unknown), one new
	// finding, one added manual certificate. unknown->manual, better health,
	// bogus health, informational finding, and automatic added are not
	// regressions.
	if result.Summary.Regressions != 7 {
		t.Fatalf("regressions = %+v", result.Regressions)
	}
	for index := 1; index < len(result.Regressions); index++ {
		previous, current := result.Regressions[index-1], result.Regressions[index]
		if previous.Fingerprint > current.Fingerprint ||
			(previous.Fingerprint == current.Fingerprint && previous.Kind > current.Kind) {
			t.Fatalf("regressions not sorted: %+v", result.Regressions)
		}
	}
}

func TestCompareCoverage(t *testing.T) {
	old := scanDoc(fixedNow, nil, nil, inventory.Coverage{
		Ratio: 0.9,
		Sources: []inventory.SourceCoverage{
			{Name: "certspotter", Status: inventory.SourceStatusOK},
			{Name: "tls", Status: inventory.SourceStatusFailed},
		},
	})
	fresh := scanDoc(fixedNow, nil, nil, inventory.Coverage{
		Ratio: 0.5,
		Sources: []inventory.SourceCoverage{
			{Name: "kube", Status: inventory.SourceStatusOK},
			{Name: "certspotter", Status: inventory.SourceStatusPartial},
			{Name: "tls", Status: inventory.SourceStatusFailed},
		},
	})
	result := Compare(old, fresh, fixedNow)
	if !result.Coverage.CoverageDecreased {
		t.Fatal("coverage_decreased = false")
	}
	if result.Coverage.OldRatio != 0.9 || result.Coverage.NewRatio != 0.5 {
		t.Fatalf("ratios = %+v", result.Coverage)
	}
	if len(result.Coverage.ChangedSources) != 2 ||
		result.Coverage.ChangedSources[0] != (SourceChange{Name: "certspotter", Old: "ok", New: "partial"}) ||
		result.Coverage.ChangedSources[1] != (SourceChange{Name: "kube", Old: "", New: "ok"}) {
		t.Fatalf("changed_sources = %+v", result.Coverage.ChangedSources)
	}
	if result.Summary.Regressions != 0 {
		t.Fatalf("coverage change produced regressions: %+v", result.Regressions)
	}
	same := Compare(fresh, fresh, fixedNow)
	if same.Coverage.CoverageDecreased || len(same.Coverage.ChangedSources) != 0 {
		t.Fatalf("identical coverage = %+v", same.Coverage)
	}
}

func TestCompareEmptyInputs(t *testing.T) {
	result := Compare(ScanDocument{}, ScanDocument{}, fixedNow)
	if result.Summary != (Summary{}) {
		t.Fatalf("summary = %+v", result.Summary)
	}
	if result.Added == nil || result.Removed == nil || result.Changed == nil ||
		result.FindingsAdded == nil || result.FindingsResolved == nil || result.Regressions == nil ||
		result.Coverage.ChangedSources == nil {
		t.Fatalf("nil slices in %+v", result)
	}
	if result.Coverage.CoverageDecreased {
		t.Fatal("empty coverage marked as decreased")
	}
	if !result.GeneratedAt.Equal(fixedNow) || !result.OldGeneratedAt.IsZero() || !result.NewGeneratedAt.IsZero() {
		t.Fatalf("timestamps = %+v", result)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "null") {
		t.Fatalf("empty result contains null: %s", encoded)
	}
}

func TestResultValidatesAgainstSchema(t *testing.T) {
	oldCert := scanCert('a', renewal.ModeAutomatic, renewal.HealthHealthy)
	newCert := oldCert
	newCert.Renewal.Mode = renewal.ModeManual
	newCert.Renewal.Health = renewal.HealthUnknown
	addedManual := scanCert('b', renewal.ModeManual, renewal.HealthUnknown)
	removed := scanCert('c', renewal.ModeUnknown, renewal.HealthUnknown)
	finding := inventory.Finding{Kind: "renewal-degraded", Fingerprint: fingerprint('a'), Names: []string{"a.example.com"}, Detail: "Ready=False"}
	resolved := inventory.Finding{Kind: "ct_only", Fingerprint: fingerprint('d'), Names: []string{"d.example.com"}, Detail: "gone"}

	old := scanDoc(fixedNow, []inventory.Certificate{oldCert, removed}, []inventory.Finding{resolved}, inventory.Coverage{
		Ratio: 0.9, Sources: []inventory.SourceCoverage{{Name: "tls", Status: inventory.SourceStatusOK}},
	})
	fresh := scanDoc(fixedNow, []inventory.Certificate{newCert, addedManual}, []inventory.Finding{finding}, inventory.Coverage{
		Ratio: 0.5, Sources: []inventory.SourceCoverage{{Name: "tls", Status: inventory.SourceStatusPartial}},
	})
	result := Compare(old, fresh, fixedNow)
	output, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var document any
	if err := json.Unmarshal(output, &document); err != nil {
		t.Fatal(err)
	}
	schema := loadSchema(t, filepath.Join("..", "..", "docs", "schema", "diff-v1.schema.json"))
	validateAgainstSchema(t, "$", schema, document)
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
