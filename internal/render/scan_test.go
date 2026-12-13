package render

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/HarnageaGabriel/scadenza/internal/diag"
	"github.com/HarnageaGabriel/scadenza/internal/inventory"
	"github.com/HarnageaGabriel/scadenza/internal/owner"
	"github.com/HarnageaGabriel/scadenza/internal/renewal"
)

func sampleScanDocument() ScanDocument {
	yes := true
	return ScanDocument{
		SchemaVersion: "scadenza.scan/v1",
		GeneratedAt:   time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC),
		Domains:       []string{"example.com"},
		SourcesUsed:   []string{"certspotter", "tls"},
		Certificates: []inventory.Certificate{{
			Fingerprint: strings.Repeat("a", 64), Serial: "abcdef", Names: []string{"example.com", "www.example.com"},
			Issuer: "CN=Example CA", NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC),
			LifetimeDays: 90, Verdict100D: "ok", Public: &yes,
			Observations: []inventory.Observation{
				{Source: inventory.SourceCertSpotter, Location: "certspotter", Detail: "Certificate Transparency issuance"},
				{Source: inventory.SourceTLS, Location: "www.example.com:443", Detail: "leaf presented; trusted=true"},
			},
			Owners: []owner.Owner{{Value: "team-web", Source: owner.SourceLabel, Location: "label/scadenza.io/owner"}},
		}, {
			Fingerprint: strings.Repeat("b", 64), Serial: "1b", Names: []string{"api.payments.example.com"},
			Issuer: "CN=Payments Internal CA", NotBefore: time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2026, 4, 5, 0, 0, 0, 0, time.UTC),
			LifetimeDays: 90, Verdict100D: inventory.VerdictNotApplicable, Public: nil,
			Observations: []inventory.Observation{
				{Source: inventory.SourceKubeSecret, Location: "payments/api-tls", Detail: "kubernetes.io/tls secret"},
				{Source: inventory.SourceCertManager, Location: "payments/api", Detail: "Certificate -> secret api-tls"},
			},
		}},
		Findings: []inventory.Finding{
			{Kind: inventory.KindMatched, Fingerprint: strings.Repeat("a", 64), Names: []string{"www.example.com"}, Detail: "matched"},
			{Kind: inventory.KindCTOnly, Fingerprint: strings.Repeat("b", 64), Names: []string{"shop.example.com"}, Detail: "ct only"},
			{Kind: inventory.KindLiveOnly, Fingerprint: strings.Repeat("c", 64), Names: []string{"api.example.com"}, Detail: "live only; private_or_untrusted"},
			{Kind: inventory.KindNotChecked, Fingerprint: strings.Repeat("d", 64), Names: []string{"*.example.com"}, Detail: "not checked"},
			{Kind: inventory.KindUnknown, Fingerprint: "", Names: []string{"x.example.com"}, Detail: "unknown"},
			{Kind: inventory.KindExceeds100D, Fingerprint: strings.Repeat("e", 64), Names: []string{"long.example.com"}, Detail: "exceeds"},
			{Kind: inventory.KindKubeOnly, Fingerprint: strings.Repeat("b", 64), Names: []string{"api.payments.example.com"}, Detail: "read from Kubernetes"},
			// Every M4b renewal risk kind is produced here so the published
			// findings.kind enum is proven to accept all of them.
			{Kind: renewal.KindRenewBeforeExceedsLifetime, Fingerprint: strings.Repeat("a", 64), Names: []string{"example.com"}, Detail: "renewBefore is not shorter than the issued lifetime"},
			{Kind: renewal.KindRenewBeforeLoopAtNextLimit, Fingerprint: strings.Repeat("a", 64), Names: []string{"example.com"}, Detail: "renewBefore reaches the next shorter lifetime"},
			{Kind: renewal.KindDurationExceedsNextLimit, Fingerprint: strings.Repeat("a", 64), Names: []string{"example.com"}, Detail: "requested duration exceeds the next public-CA lifetime"},
			{Kind: renewal.KindRenewalDegraded, Fingerprint: strings.Repeat("a", 64), Names: []string{"example.com"}, Detail: "renewal health is degraded"},
			{Kind: renewal.KindManualRenewalAfterLimit, Fingerprint: strings.Repeat("b", 64), Names: []string{"api.payments.example.com"}, Detail: "manual renewal is due after the next step"},
			{Kind: renewal.KindRenewalConfigInvalid, Fingerprint: strings.Repeat("b", 64), Names: []string{"api.payments.example.com"}, Detail: "spec.duration must be greater than spec.renewBefore"},
		},
		Unresolved:  []inventory.Unresolved{{Name: "*.example.com", Reason: "wildcard", Detail: "wildcard"}},
		ProbeErrors: []inventory.ProbeError{{Host: "api.example.com", Port: 443, Class: "refused", Detail: "probe api.example.com:443: refused"}},
		Diagnostics: []diag.Diagnostic{},
	}
}

func TestScanJSONArraysAreNeverNull(t *testing.T) {
	document := ScanDocument{
		Certificates: []inventory.Certificate{{}},
		Findings:     []inventory.Finding{{}},
	}
	var output bytes.Buffer
	if err := Scan(&output, "json", document); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"domains", "sources_used", "certificates", "names", "observations", "owners", "findings", "unresolved", "probe_errors", "diagnostics"} {
		if strings.Contains(output.String(), `"`+field+`":null`) {
			t.Fatalf("JSON contains null %s array: %s", field, output.String())
		}
	}
}

func TestScanFormats(t *testing.T) {
	document := sampleScanDocument()
	for _, format := range []string{"json", "csv", "table"} {
		t.Run(format, func(t *testing.T) {
			var output bytes.Buffer
			if err := Scan(&output, format, document); err != nil {
				t.Fatal(err)
			}
			if format == "json" && !strings.Contains(output.String(), "scadenza.scan/v1") {
				t.Fatalf("output = %q", output.String())
			}
			if format == "table" && (!strings.Contains(output.String(), "FINDINGS") || !strings.Contains(output.String(), "live_only")) {
				t.Fatalf("output = %q", output.String())
			}
			if format == "csv" && !strings.Contains(output.String(), "fingerprint_sha256,serial,names") {
				t.Fatalf("output = %q", output.String())
			}
		})
	}
	if err := Scan(&bytes.Buffer{}, "xml", document); err == nil {
		t.Fatal("expected format error")
	}
}

type scanSchema struct {
	Required   []string `json:"required"`
	Properties struct {
		Certificates struct {
			Items struct {
				AdditionalProperties *bool    `json:"additionalProperties"`
				Required             []string `json:"required"`
				Properties           map[string]struct {
					Properties map[string]struct {
						Enum []string `json:"enum"`
					} `json:"properties"`
					Items struct {
						Properties map[string]struct {
							Enum []string `json:"enum"`
						} `json:"properties"`
					} `json:"items"`
				} `json:"properties"`
			} `json:"items"`
		} `json:"certificates"`
		Findings struct {
			Items struct {
				Required   []string `json:"required"`
				Properties struct {
					Kind struct {
						Enum []string `json:"enum"`
					} `json:"kind"`
				} `json:"properties"`
			} `json:"items"`
		} `json:"findings"`
		Unresolved struct {
			Items struct {
				Properties struct {
					Reason struct {
						Enum []string `json:"enum"`
					} `json:"reason"`
				} `json:"properties"`
			} `json:"items"`
		} `json:"unresolved"`
		ProbeErrors struct {
			Items struct {
				Properties struct {
					Class struct {
						Enum []string `json:"enum"`
					} `json:"class"`
				} `json:"properties"`
			} `json:"items"`
		} `json:"probe_errors"`
	} `json:"properties"`
}

func loadScanSchema(t *testing.T) scanSchema {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "schema", "scan-v1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema scanSchema
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	return schema
}

func TestScanJSONMatchesPublishedSchema(t *testing.T) {
	schema := loadScanSchema(t)
	var output bytes.Buffer
	if err := Scan(&output, "json", sampleScanDocument()); err != nil {
		t.Fatal(err)
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(output.Bytes(), &object); err != nil {
		t.Fatal(err)
	}
	for _, field := range schema.Required {
		if _, ok := object[field]; !ok {
			t.Errorf("required top-level field %q missing", field)
		}
	}
	if len(object) != len(schema.Required) {
		t.Fatalf("top-level fields = %v, schema requires %v", keys(object), schema.Required)
	}

	var document struct {
		Certificates []map[string]json.RawMessage `json:"certificates"`
		Findings     []map[string]json.RawMessage `json:"findings"`
		Unresolved   []map[string]json.RawMessage `json:"unresolved"`
		ProbeErrors  []map[string]json.RawMessage `json:"probe_errors"`
	}
	if err := json.Unmarshal(output.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	certificate := schema.Properties.Certificates.Items
	if certificate.AdditionalProperties == nil || *certificate.AdditionalProperties {
		t.Fatal("certificate schema must set additionalProperties false")
	}
	for _, emitted := range document.Certificates {
		// Every required field must be present and no undeclared field may be
		// emitted, because the schema sets additionalProperties false. Optional
		// fields such as the owners array are present even when empty.
		for _, field := range certificate.Required {
			if _, ok := emitted[field]; !ok {
				t.Errorf("certificate missing required field %q", field)
			}
		}
		for name := range emitted {
			if _, ok := certificate.Properties[name]; !ok {
				t.Errorf("certificate emitted undeclared property %q", name)
			}
		}
		var observations []map[string]string
		if err := json.Unmarshal(emitted["observations"], &observations); err != nil {
			t.Fatalf("decode observations: %v", err)
		}
		sourceEnum := certificate.Properties["observations"].Items.Properties["source"].Enum
		for _, observation := range observations {
			if !slices.Contains(sourceEnum, observation["source"]) {
				t.Errorf("observation source %q not in enum %v", observation["source"], sourceEnum)
			}
		}
	}
	for _, finding := range document.Findings {
		for _, field := range schema.Properties.Findings.Items.Required {
			if _, ok := finding[field]; !ok {
				t.Errorf("finding missing %q", field)
			}
		}
		var kind string
		if err := json.Unmarshal(finding["kind"], &kind); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(schema.Properties.Findings.Items.Properties.Kind.Enum, kind) {
			t.Errorf("finding kind %q not in enum", kind)
		}
	}
	// M4b renewal risk kinds are findings too, so the published enum must accept
	// each one and the sample document must exercise each one.
	emitted := map[string]bool{}
	for _, finding := range document.Findings {
		var kind string
		if err := json.Unmarshal(finding["kind"], &kind); err != nil {
			t.Fatal(err)
		}
		emitted[kind] = true
	}
	for _, kind := range []string{
		renewal.KindRenewBeforeExceedsLifetime,
		renewal.KindRenewBeforeLoopAtNextLimit,
		renewal.KindDurationExceedsNextLimit,
		renewal.KindRenewalDegraded,
		renewal.KindManualRenewalAfterLimit,
		renewal.KindRenewalConfigInvalid,
	} {
		if !emitted[kind] {
			t.Errorf("the sample document emits no %q finding", kind)
		}
		if !slices.Contains(schema.Properties.Findings.Items.Properties.Kind.Enum, kind) {
			t.Errorf("renewal finding kind %q not in the published enum", kind)
		}
	}
	for _, unresolved := range document.Unresolved {
		var reason string
		if err := json.Unmarshal(unresolved["reason"], &reason); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(schema.Properties.Unresolved.Items.Properties.Reason.Enum, reason) {
			t.Errorf("unresolved reason %q not in enum", reason)
		}
	}
	for _, probeError := range document.ProbeErrors {
		var class string
		if err := json.Unmarshal(probeError["class"], &class); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(schema.Properties.ProbeErrors.Items.Properties.Class.Enum, class) {
			t.Errorf("probe error class %q not in enum", class)
		}
	}
}

func TestScanCSVFormulaInjection(t *testing.T) {
	for _, prefix := range []string{"=", "+", "-", "@", "\t", "\r"} {
		no := false
		document := ScanDocument{Certificates: []inventory.Certificate{{
			Fingerprint: "f", Serial: prefix + "1", Names: []string{prefix + "name"}, Issuer: prefix + "CA",
			Verdict100D: "ok", Public: &no,
			Observations: []inventory.Observation{{Source: inventory.SourceTLS, Location: prefix + "host:443", Detail: prefix + "detail"}},
		}}}
		var output bytes.Buffer
		if err := Scan(&output, "csv", document); err != nil {
			t.Fatal(err)
		}
		rows, err := csv.NewReader(&output).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		row := rows[1]
		for _, index := range []int{1, 2, 3, 10, 11} {
			cell := row[index]
			if prefix == "\t" || prefix == "\r" {
				// The sanitizer turns a leading tab or carriage return into a
				// single space before the formula guard runs, so the cell keeps
				// no control character and is no longer a formula.
				if !strings.HasPrefix(cell, " ") {
					t.Errorf("prefix %q column %d = %q", prefix, index, cell)
				}
				continue
			}
			if !strings.HasPrefix(cell, "'"+prefix) {
				t.Errorf("prefix %q column %d = %q", prefix, index, cell)
			}
		}
	}
}

func TestScanCSVRowPerObservation(t *testing.T) {
	yes := true
	document := ScanDocument{Certificates: []inventory.Certificate{{
		Fingerprint: strings.Repeat("a", 64), Verdict100D: "ok", Public: &yes,
		Observations: []inventory.Observation{
			{Source: inventory.SourceCertSpotter, Location: "certspotter", Detail: "ct"},
			{Source: inventory.SourceCrtSH, Location: "crtsh", Detail: "ct"},
			{Source: inventory.SourceTLS, Location: "host:443", Detail: "tls"},
		},
	}}}
	var output bytes.Buffer
	if err := Scan(&output, "csv", document); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&output).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 {
		t.Fatalf("csv rows = %d, want 4", len(rows))
	}
}

func keys(values map[string]json.RawMessage) []string {
	result := make([]string, 0, len(values))
	for key := range values {
		result = append(result, key)
	}
	slices.Sort(result)
	return result
}

func TestScanTableStripsControlCharacters(t *testing.T) {
	yes := true
	document := ScanDocument{Certificates: []inventory.Certificate{{
		Fingerprint:  strings.Repeat("a", 64),
		Serial:       "1b",
		Names:        []string{"evil\x1b[31m.example.com", "a\nb.example.com"},
		Issuer:       "\x1b]0;pwned\x07CN=CA",
		Verdict100D:  "ok",
		Public:       &yes,
		Observations: []inventory.Observation{{Source: inventory.SourceTLS, Location: "host:443", Detail: "leaf"}},
	}}, Findings: []inventory.Finding{{
		Kind:        inventory.KindCTOnly,
		Fingerprint: strings.Repeat("a", 64),
		Names:       []string{"a\nb.example.com"},
		Detail:      "line1\nline2\x1b[0m",
	}}}
	var output bytes.Buffer
	if err := Scan(&output, "table", document); err != nil {
		t.Fatal(err)
	}
	rendered := output.String()
	for _, bad := range []string{"\x1b", "\x07", "line1\nline2"} {
		if strings.Contains(rendered, bad) {
			t.Fatalf("table output contains %q:\n%s", bad, rendered)
		}
	}
	for _, want := range []string{"evil[31m.example.com", "a b.example.com", "line1 line2"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("stripped output missing %q:\n%s", want, rendered)
		}
	}
}

func TestScanTableRisksAndGrouping(t *testing.T) {
	yes := true
	document := ScanDocument{Certificates: []inventory.Certificate{
		{
			Fingerprint: strings.Repeat("a", 64), Names: []string{"api.example.com"}, Verdict100D: "ok", Public: &yes,
			Owners:  []owner.Owner{{Value: "team-web", Source: owner.SourceLabel}},
			Renewal: renewal.Classification{Mode: renewal.ModeAutomatic, Health: renewal.HealthDegraded, Risks: []renewal.Risk{{Kind: renewal.KindRenewalDegraded, Detail: "Ready=False"}}},
		},
		{
			Fingerprint: strings.Repeat("b", 64), Names: []string{"www.example.com"}, Verdict100D: "ok", Public: &yes,
			Renewal: renewal.Classification{Mode: renewal.ModeUnknown, Health: renewal.HealthUnknown},
		},
	}}
	for _, groupBy := range []string{GroupOwner, GroupNames} {
		var output bytes.Buffer
		if err := ScanGrouped(&output, "table", document, groupBy); err != nil {
			t.Fatal(err)
		}
		rendered := output.String()
		if !strings.Contains(rendered, "GROUP "+groupBy+": ") {
			t.Errorf("grouping %q missing:\n%s", groupBy, rendered)
		}
		if !strings.Contains(rendered, "MODE") || !strings.Contains(rendered, "HEALTH") {
			t.Errorf("table missing MODE/HEALTH columns:\n%s", rendered)
		}
		if !strings.Contains(rendered, "RISKS") || !strings.Contains(rendered, renewal.KindRenewalDegraded) {
			t.Errorf("table missing the risks summary:\n%s", rendered)
		}
		if groupBy == GroupOwner && !strings.Contains(rendered, "(unowned)") {
			t.Errorf("table missing the unowned group:\n%s", rendered)
		}
	}
}

func TestScanTableRenewalSummary(t *testing.T) {
	document := ScanDocument{Certificates: []inventory.Certificate{
		{Fingerprint: strings.Repeat("a", 64), Renewal: renewal.Classification{Mode: renewal.ModeAutomatic}},
		{Fingerprint: strings.Repeat("b", 64), Renewal: renewal.Classification{Mode: renewal.ModeManual}},
		{Fingerprint: strings.Repeat("c", 64), Renewal: renewal.Classification{Mode: renewal.ModeUnknown}},
		{Fingerprint: strings.Repeat("d", 64)},
	}}
	const want = "RENEWAL certificates=4 automatic=1 manual=1 unknown=2\n"
	for _, groupBy := range []string{GroupNone, GroupOwner, GroupNames} {
		var output bytes.Buffer
		if err := ScanGrouped(&output, "table", document, groupBy); err != nil {
			t.Fatal(err)
		}
		rendered := output.String()
		if !strings.Contains(rendered, want) {
			t.Errorf("grouping %q missing renewal summary %q:\n%s", groupBy, want, rendered)
		}
		if !strings.Contains(rendered, want+"COVERAGE ") {
			t.Errorf("grouping %q renewal summary not immediately before COVERAGE:\n%s", groupBy, rendered)
		}
	}
}

func TestScanTableASCIIOutputUnchanged(t *testing.T) {
	yes := true
	document := ScanDocument{Certificates: []inventory.Certificate{
		{Fingerprint: strings.Repeat("a", 64), Serial: "1b", Names: []string{"api.example.com"}, Issuer: "CN=Example CA", Verdict100D: "ok", Public: &yes, Observations: []inventory.Observation{{Source: inventory.SourceTLS}}, Owners: []owner.Owner{{Value: "team-web", Source: owner.SourceLabel}}, Renewal: renewal.Classification{Mode: renewal.ModeAutomatic, Health: renewal.HealthDegraded, Risks: []renewal.Risk{{Kind: renewal.KindRenewalDegraded, Detail: "Ready=False"}}}},
		{Fingerprint: strings.Repeat("b", 64), Names: []string{"www.example.com"}, Verdict100D: "ok", Public: &yes, Renewal: renewal.Classification{Mode: renewal.ModeUnknown, Health: renewal.HealthUnknown}},
	}, Findings: []inventory.Finding{{Kind: inventory.KindCTOnly, Fingerprint: strings.Repeat("b", 64), Names: []string{"www.example.com"}, Detail: "no live observation"}}, Coverage: inventory.Coverage{TargetsRequested: 2, TargetsProbed: 1, Ratio: 0.5, Sources: []inventory.SourceCoverage{{Name: "tls", Status: "ok"}}}}
	var output bytes.Buffer
	if err := ScanGrouped(&output, "table", document, GroupOwner); err != nil {
		t.Fatal(err)
	}
	const want = `FINGERPRINT SHA256  SERIAL  DAYS  100D  MODE  HEALTH  PUBLIC  OBSERVATIONS  ISSUER  NAMES  OWNERS
GROUP owner: (unowned)
bbbbbbbbbbbb…    0  ok  unknown  unknown  yes  -    www.example.com  -
GROUP owner: team-web
aaaaaaaaaaaa…  1b  0  ok  automatic  degraded  yes  tls  Example CA  api.example.com  team-web (label)
FINDINGS
KIND     FINGERPRINT    NAMES            DETAIL
ct_only  bbbbbbbbbbbb…  www.example.com  no live observation
RISKS
KIND              FINGERPRINT    NAMES            EFFECTIVE  DETAIL
renewal-degraded  aaaaaaaaaaaa…  api.example.com  -          Ready=False
RENEWAL certificates=2 automatic=1 manual=0 unknown=1
COVERAGE requested=2 probed=1 failed=0 not_checked=0 ratio=50.00% sources=tls:ok
`
	if output.String() != want {
		t.Fatalf("ASCII table output changed:\ngot  %q\nwant %q", output.String(), want)
	}
}

func TestScanTableAbbreviatesIdentifiers(t *testing.T) {
	yes := true
	fingerprint := strings.Repeat("a", 64)
	serial := strings.Repeat("f", 40)
	issuer := "CN=Example CA, O=Org, C=US"
	document := ScanDocument{
		Certificates: []inventory.Certificate{{
			Fingerprint: fingerprint, Serial: serial, Names: []string{"api.example.com"}, Issuer: issuer,
			Verdict100D: "ok", Public: &yes, Observations: []inventory.Observation{{Source: inventory.SourceTLS}},
		}},
		Findings: []inventory.Finding{{Kind: inventory.KindCTOnly, Fingerprint: fingerprint, Names: []string{"api.example.com"}, Detail: "ct only"}},
	}
	var table bytes.Buffer
	if err := Scan(&table, "table", document); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{fingerprint[:12] + "…", serial[:12] + "…", "Example CA"} {
		if !strings.Contains(table.String(), want) {
			t.Errorf("table missing %q:\n%s", want, table.String())
		}
	}
	for _, absent := range []string{fingerprint, serial, "O=Org"} {
		if strings.Contains(table.String(), absent) {
			t.Errorf("table carries the full value %q:\n%s", absent, table.String())
		}
	}
	for _, format := range []string{"json", "csv"} {
		var output bytes.Buffer
		if err := Scan(&output, format, document); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{fingerprint, serial, issuer} {
			if !strings.Contains(output.String(), want) {
				t.Errorf("%s missing the full value %q", format, want)
			}
		}
	}
}

func TestScanTableGroupsNotCheckedByReason(t *testing.T) {
	findings := []inventory.Finding{
		{Kind: inventory.KindNotChecked, Fingerprint: strings.Repeat("a", 64), Names: []string{"*.a.example.com"}, Detail: "not verified as absent: *.a.example.com (wildcard)"},
		{Kind: inventory.KindNotChecked, Fingerprint: strings.Repeat("b", 64), Names: []string{"*.b.example.com"}, Detail: "not verified as absent: *.b.example.com (wildcard)"},
		{Kind: inventory.KindNotChecked, Fingerprint: strings.Repeat("c", 64), Names: []string{"c.example.com"}, Detail: "not verified as absent: c.example.com (probe-error:dns)"},
		{Kind: inventory.KindNotChecked, Fingerprint: strings.Repeat("d", 64), Names: []string{"*.d.example.com", "d.example.com"}, Detail: "not verified as absent: *.d.example.com (wildcard), d.example.com (probe-error:dns)"},
		{Kind: inventory.KindNotChecked, Fingerprint: strings.Repeat("e", 64), Names: []string{"e.example.com"}, Detail: "certificate expired before the scan; not compared"},
		{Kind: inventory.KindCTOnly, Fingerprint: strings.Repeat("f", 64), Names: []string{"f.example.com"}, Detail: "issued in Certificate Transparency and not presented by any probed host"},
	}
	document := ScanDocument{Findings: findings, Coverage: inventory.Coverage{TargetsRequested: 2, TargetsProbed: 1, NamesNotChecked: 5, Ratio: 0.5, Sources: []inventory.SourceCoverage{{Name: "tls", Status: "partial"}}}}
	var table bytes.Buffer
	if err := Scan(&table, "table", document); err != nil {
		t.Fatal(err)
	}
	rendered := table.String()
	for _, want := range []string{
		"3 certificate(s): wildcard; full list: --format json or --format csv",
		"2 certificate(s): probe-error:dns; full list: --format json or --format csv",
		"1 certificate(s): certificate expired before the scan; not compared; full list: --format json or --format csv",
		"COVERAGE requested=2 probed=1 failed=0 not_checked=5 ratio=50.00% sources=tls:partial",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("table missing %q:\n%s", want, rendered)
		}
	}
	if got := strings.Count(rendered, "\nnot_checked"); got != 3 {
		t.Errorf("not_checked rows = %d, want one per reason:\n%s", got, rendered)
	}
	if !strings.Contains(rendered, "ct_only") || !strings.Contains(rendered, "ffffffffffff…") {
		t.Errorf("table lost the ct_only row:\n%s", rendered)
	}
	var jsonOutput bytes.Buffer
	if err := Scan(&jsonOutput, "json", document); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(jsonOutput.String(), `"kind":"not_checked"`); got != 5 {
		t.Errorf("JSON not_checked findings = %d, want every certificate kept", got)
	}
}

func TestNotCheckedReasons(t *testing.T) {
	cases := []struct {
		name   string
		detail string
		want   []string
	}{
		{"fixed sentence", "certificate expired before the scan; not compared", []string{"certificate expired before the scan; not compared"}},
		{"comma in name", "not verified as absent: Acme, Inc. (probe-error:dns), b.example.com (wildcard)", []string{"probe-error:dns", "wildcard"}},
		{"paren in name", "not verified as absent: a (b.example.com (probe-error:dns)", []string{"probe-error:dns"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := notCheckedReasons(tc.detail); !slices.Equal(got, tc.want) {
				t.Errorf("notCheckedReasons(%q) = %q, want %q", tc.detail, got, tc.want)
			}
		})
	}
}

func TestDisplayIssuer(t *testing.T) {
	cases := []struct {
		name  string
		value string
		want  string
	}{
		{"plain CN", "CN=Example CA", "Example CA"},
		{"escaped comma", `CN=Acme\, Inc., O=Org, C=US`, "Acme, Inc."},
		{"slash in CN", "CN=Example/CA, O=Org", "Example/CA"},
		{"semicolon in CN", "CN=Example;CA, O=Org", "Example;CA"},
		{"no CN", "O=Org, C=US", "O=Org, C=US"},
		{"spaces after commas", "C=US, O=SSL Corporation, CN=SSL.com EV SSL Intermediate CA", "SSL.com EV SSL Intermediate CA"},
		{"multi-valued RDN", "CN=Example CA+OU=Unit, O=Org", "Example CA"},
		{"escaped plus", `CN=Example\+CA, O=Org`, "Example+CA"},
		{"escaped backslash", `CN=Example\\CA`, `Example\CA`},
		{"lowercase cn", "cn=Example CA", "Example CA"},
		{"empty CN keeps full text", "CN=", "CN="},
		{"empty value", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := displayIssuer(tc.value); got != tc.want {
				t.Errorf("displayIssuer(%q) = %q, want %q", tc.value, got, tc.want)
			}
		})
	}
}
