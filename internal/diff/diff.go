// Package diff compares two scadenza.scan/v1 documents into a
// scadenza.diff/v1 report. It is pure: it performs no I/O, reads no clock, and
// never infers a change the evidence cannot settle. See
// docs/adr/0012-snapshot-diff.md.
package diff

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/HarnageaGabriel/scadenza/internal/config"
	"github.com/HarnageaGabriel/scadenza/internal/inventory"
	"github.com/HarnageaGabriel/scadenza/internal/owner"
	"github.com/HarnageaGabriel/scadenza/internal/renewal"
)

// SchemaVersion is the schema_version of a diff document.
const SchemaVersion = "scadenza.diff/v1"

const scanSchemaVersion = "scadenza.scan/v1"

// Regression kinds are the closed list of regressions reported by Compare.
const (
	// RegressionNewFinding is a new finding whose kind is in the default
	// --fail-on set.
	RegressionNewFinding = "new-finding"
	// RegressionRenewalMode is a renewal mode change from automatic to manual
	// or unknown.
	RegressionRenewalMode = "renewal-mode"
	// RegressionRenewalHealth is a renewal health change to a worse level.
	RegressionRenewalHealth = "renewal-health"
	// RegressionManualCertificateAdded is a certificate added with renewal
	// mode manual.
	RegressionManualCertificateAdded = "manual-certificate-added"
)

// ScanDocument is the subset of scadenza.scan/v1 that a diff reads. Unknown
// fields are ignored when decoding.
type ScanDocument struct {
	SchemaVersion string                  `json:"schema_version"`
	GeneratedAt   time.Time               `json:"generated_at"`
	Certificates  []inventory.Certificate `json:"certificates"`
	Findings      []inventory.Finding     `json:"findings"`
	Coverage      inventory.Coverage      `json:"coverage"`
}

// Decode decodes one scadenza.scan/v1 document. Unknown fields are ignored and
// another schema_version is rejected. The required inventory arrays and coverage
// must be present and non-null, array elements must not be null, every
// certificate needs a fingerprint_sha256, and fingerprints must be unique.
func Decode(data []byte) (ScanDocument, error) {
	var document ScanDocument
	if err := json.Unmarshal(data, &document); err != nil {
		return ScanDocument{}, fmt.Errorf("decode scan document: %w", err)
	}
	if document.SchemaVersion != scanSchemaVersion {
		return ScanDocument{}, fmt.Errorf("unsupported schema_version %q: want %q", document.SchemaVersion, scanSchemaVersion)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return ScanDocument{}, fmt.Errorf("decode scan document: %w", err)
	}
	if err := validateScanDocument(raw, document); err != nil {
		return ScanDocument{}, err
	}
	return document, nil
}

func validateScanDocument(raw map[string]json.RawMessage, document ScanDocument) error {
	for _, key := range []string{"certificates", "findings", "coverage"} {
		value, ok := raw[key]
		if !ok {
			return fmt.Errorf("missing %s", key)
		}
		if isJSONNull(value) {
			return fmt.Errorf("null %s", key)
		}
	}
	if err := rejectNullElements(raw["certificates"], "certificates"); err != nil {
		return err
	}
	if err := rejectNullElements(raw["findings"], "findings"); err != nil {
		return err
	}
	var coverage struct {
		Sources json.RawMessage `json:"sources"`
	}
	if err := json.Unmarshal(raw["coverage"], &coverage); err != nil {
		return fmt.Errorf("decode coverage: %w", err)
	}
	if len(coverage.Sources) > 0 {
		if err := rejectNullElements(coverage.Sources, "coverage sources"); err != nil {
			return err
		}
	}
	seen := map[string]bool{}
	for _, certificate := range document.Certificates {
		if certificate.Fingerprint == "" {
			return fmt.Errorf("certificate missing fingerprint_sha256")
		}
		if seen[certificate.Fingerprint] {
			return fmt.Errorf("duplicate fingerprint_sha256 %q", certificate.Fingerprint)
		}
		seen[certificate.Fingerprint] = true
	}
	return nil
}

func rejectNullElements(raw json.RawMessage, name string) error {
	var elements []json.RawMessage
	if err := json.Unmarshal(raw, &elements); err != nil {
		return fmt.Errorf("decode %s: %w", name, err)
	}
	for index, element := range elements {
		if isJSONNull(element) {
			return fmt.Errorf("%s[%d] is null", name, index)
		}
	}
	return nil
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

// RenewalSummary is the compared renewal subset of a certificate.
type RenewalSummary struct {
	Mode   string `json:"mode"`
	Health string `json:"health"`
}

// Certificate is the compared certificate subset used for added and removed
// entries and as the old/new side of a changed entry.
type Certificate struct {
	Fingerprint       string         `json:"fingerprint_sha256"`
	Names             []string       `json:"names"`
	Public            *bool          `json:"public"`
	CorrelationMethod string         `json:"correlation_method"`
	Owners            []owner.Owner  `json:"owners"`
	Renewal           RenewalSummary `json:"renewal"`
}

// Changed is one certificate present in both documents whose compared fields
// differ.
type Changed struct {
	Fingerprint string      `json:"fingerprint_sha256"`
	Old         Certificate `json:"old"`
	New         Certificate `json:"new"`
}

// Finding is one finding entry.
type Finding struct {
	Kind        string   `json:"kind"`
	Fingerprint string   `json:"fingerprint"`
	Names       []string `json:"names"`
	Detail      string   `json:"detail"`
}

// Regression is one entry of the closed regression list.
type Regression struct {
	Kind        string   `json:"kind"`
	Fingerprint string   `json:"fingerprint"`
	Names       []string `json:"names"`
	Detail      string   `json:"detail"`
}

// SourceChange is one coverage source whose status differs between documents.
type SourceChange struct {
	Name string `json:"name"`
	Old  string `json:"old"`
	New  string `json:"new"`
}

// Coverage compares the two coverage sections.
type Coverage struct {
	OldRatio          float64        `json:"old_ratio"`
	NewRatio          float64        `json:"new_ratio"`
	CoverageDecreased bool           `json:"coverage_decreased"`
	ChangedSources    []SourceChange `json:"changed_sources"`
}

// Summary counts every list in the diff.
type Summary struct {
	Added            int `json:"added"`
	Removed          int `json:"removed"`
	Changed          int `json:"changed"`
	FindingsAdded    int `json:"findings_added"`
	FindingsResolved int `json:"findings_resolved"`
	Regressions      int `json:"regressions"`
}

// Result is the stable scadenza.diff/v1 JSON document.
type Result struct {
	SchemaVersion    string        `json:"schema_version"`
	GeneratedAt      time.Time     `json:"generated_at"`
	OldGeneratedAt   time.Time     `json:"old_generated_at"`
	NewGeneratedAt   time.Time     `json:"new_generated_at"`
	Summary          Summary       `json:"summary"`
	Added            []Certificate `json:"added"`
	Removed          []Certificate `json:"removed"`
	Changed          []Changed     `json:"changed"`
	FindingsAdded    []Finding     `json:"findings_added"`
	FindingsResolved []Finding     `json:"findings_resolved"`
	Regressions      []Regression  `json:"regressions"`
	Coverage         Coverage      `json:"coverage"`
}

// Compare compares an old and a new scan document at the given instant. A
// change the evidence cannot settle is not a regression.
func Compare(old, fresh ScanDocument, now time.Time) Result {
	oldCertificates := map[string]inventory.Certificate{}
	for _, certificate := range old.Certificates {
		oldCertificates[certificate.Fingerprint] = certificate
	}
	newCertificates := map[string]inventory.Certificate{}
	for _, certificate := range fresh.Certificates {
		newCertificates[certificate.Fingerprint] = certificate
	}

	added := []Certificate{}
	removed := []Certificate{}
	changed := []Changed{}
	regressions := []Regression{}

	for fingerprint, certificate := range newCertificates {
		if _, ok := oldCertificates[fingerprint]; !ok {
			summary := summarize(certificate)
			added = append(added, summary)
			if summary.Renewal.Mode == string(renewal.ModeManual) {
				regressions = append(regressions, Regression{
					Kind:        RegressionManualCertificateAdded,
					Fingerprint: summary.Fingerprint,
					Names:       summary.Names,
					Detail:      "certificate added with renewal mode manual",
				})
			}
		}
	}
	for _, certificate := range old.Certificates {
		if _, ok := newCertificates[certificate.Fingerprint]; !ok {
			removed = append(removed, summarize(certificate))
		}
	}
	for _, certificate := range fresh.Certificates {
		previous, ok := oldCertificates[certificate.Fingerprint]
		if !ok {
			continue
		}
		oldSummary := summarize(previous)
		newSummary := summarize(certificate)
		if !certificateChanged(oldSummary, newSummary) {
			continue
		}
		changed = append(changed, Changed{
			Fingerprint: certificate.Fingerprint,
			Old:         oldSummary,
			New:         newSummary,
		})
		if oldSummary.Renewal.Mode == string(renewal.ModeAutomatic) &&
			(newSummary.Renewal.Mode == string(renewal.ModeManual) || newSummary.Renewal.Mode == string(renewal.ModeUnknown)) {
			regressions = append(regressions, Regression{
				Kind:        RegressionRenewalMode,
				Fingerprint: newSummary.Fingerprint,
				Names:       newSummary.Names,
				Detail:      fmt.Sprintf("renewal mode changed from %s to %s", oldSummary.Renewal.Mode, newSummary.Renewal.Mode),
			})
		}
		if healthWorse(oldSummary.Renewal.Health, newSummary.Renewal.Health) {
			regressions = append(regressions, Regression{
				Kind:        RegressionRenewalHealth,
				Fingerprint: newSummary.Fingerprint,
				Names:       newSummary.Names,
				Detail:      fmt.Sprintf("renewal health changed from %s to %s", oldSummary.Renewal.Health, newSummary.Renewal.Health),
			})
		}
	}

	sort.SliceStable(added, func(i, j int) bool { return added[i].Fingerprint < added[j].Fingerprint })
	sort.SliceStable(removed, func(i, j int) bool { return removed[i].Fingerprint < removed[j].Fingerprint })
	sort.SliceStable(changed, func(i, j int) bool { return changed[i].Fingerprint < changed[j].Fingerprint })

	findingsAdded, findingsResolved := compareFindings(old.Findings, fresh.Findings)

	failOn := map[string]bool{}
	for _, kind := range config.DefaultFailOn() {
		failOn[kind] = true
	}
	for _, finding := range findingsAdded {
		if !failOn[finding.Kind] {
			continue
		}
		regressions = append(regressions, Regression{
			Kind:        RegressionNewFinding,
			Fingerprint: finding.Fingerprint,
			Names:       finding.Names,
			Detail:      fmt.Sprintf("new finding %s: %s", finding.Kind, finding.Detail),
		})
	}

	sort.SliceStable(regressions, func(i, j int) bool {
		if regressions[i].Fingerprint != regressions[j].Fingerprint {
			return regressions[i].Fingerprint < regressions[j].Fingerprint
		}
		if regressions[i].Kind != regressions[j].Kind {
			return regressions[i].Kind < regressions[j].Kind
		}
		return regressions[i].Detail < regressions[j].Detail
	})

	coverage := compareCoverage(old.Coverage, fresh.Coverage)

	return Result{
		SchemaVersion:  SchemaVersion,
		GeneratedAt:    now,
		OldGeneratedAt: old.GeneratedAt,
		NewGeneratedAt: fresh.GeneratedAt,
		Summary: Summary{
			Added:            len(added),
			Removed:          len(removed),
			Changed:          len(changed),
			FindingsAdded:    len(findingsAdded),
			FindingsResolved: len(findingsResolved),
			Regressions:      len(regressions),
		},
		Added:            added,
		Removed:          removed,
		Changed:          changed,
		FindingsAdded:    findingsAdded,
		FindingsResolved: findingsResolved,
		Regressions:      regressions,
		Coverage:         coverage,
	}
}

func summarize(certificate inventory.Certificate) Certificate {
	names := append([]string{}, certificate.Names...)
	owners := canonicalOwners(certificate.Owners)
	return Certificate{
		Fingerprint:       certificate.Fingerprint,
		Names:             names,
		Public:            certificate.Public,
		CorrelationMethod: certificate.CorrelationMethod,
		Owners:            owners,
		Renewal: RenewalSummary{
			Mode:   string(certificate.Renewal.Mode),
			Health: string(certificate.Renewal.Health),
		},
	}
}

func certificateChanged(old, fresh Certificate) bool {
	if old.Renewal.Mode != fresh.Renewal.Mode ||
		old.Renewal.Health != fresh.Renewal.Health ||
		old.CorrelationMethod != fresh.CorrelationMethod {
		return true
	}
	if !samePublic(old.Public, fresh.Public) {
		return true
	}
	return !sameOwners(old.Owners, fresh.Owners)
}

func samePublic(old, fresh *bool) bool {
	if old == nil || fresh == nil {
		return old == nil && fresh == nil
	}
	return *old == *fresh
}

func canonicalOwners(owners []owner.Owner) []owner.Owner {
	result := append([]owner.Owner{}, owners...)
	sort.SliceStable(result, func(i, j int) bool {
		if result[i].Value != result[j].Value {
			return result[i].Value < result[j].Value
		}
		if result[i].Source != result[j].Source {
			return result[i].Source < result[j].Source
		}
		return result[i].Location < result[j].Location
	})
	return result
}

func sameOwners(old, fresh []owner.Owner) bool {
	if len(old) != len(fresh) {
		return false
	}
	for index := range old {
		if old[index] != fresh[index] {
			return false
		}
	}
	return true
}

// Health levels are ordered as declared in internal/renewal: healthy,
// degraded, configured, unknown. A later level is worse; an unknown value is
// never a regression.
func healthWorse(old, fresh string) bool {
	oldRank, oldKnown := healthRank(old)
	newRank, newKnown := healthRank(fresh)
	return oldKnown && newKnown && newRank > oldRank
}

func healthRank(health string) (int, bool) {
	switch renewal.Health(health) {
	case renewal.HealthHealthy:
		return 0, true
	case renewal.HealthDegraded:
		return 1, true
	case renewal.HealthConfigured:
		return 2, true
	case renewal.HealthUnknown:
		return 3, true
	}
	return 0, false
}

func compareFindings(old, fresh []inventory.Finding) ([]Finding, []Finding) {
	type findingKey struct {
		kind        string
		fingerprint string
		detail      string
	}
	oldKeys := map[findingKey]bool{}
	for _, finding := range old {
		oldKeys[findingKey{finding.Kind, finding.Fingerprint, finding.Detail}] = true
	}
	newKeys := map[findingKey]bool{}
	for _, finding := range fresh {
		newKeys[findingKey{finding.Kind, finding.Fingerprint, finding.Detail}] = true
	}
	added := []Finding{}
	seenAdded := map[findingKey]bool{}
	for _, finding := range fresh {
		key := findingKey{finding.Kind, finding.Fingerprint, finding.Detail}
		if !oldKeys[key] && !seenAdded[key] {
			seenAdded[key] = true
			added = append(added, summarizeFinding(finding))
		}
	}
	resolved := []Finding{}
	seenResolved := map[findingKey]bool{}
	for _, finding := range old {
		key := findingKey{finding.Kind, finding.Fingerprint, finding.Detail}
		if !newKeys[key] && !seenResolved[key] {
			seenResolved[key] = true
			resolved = append(resolved, summarizeFinding(finding))
		}
	}
	sortFindings(added)
	sortFindings(resolved)
	return added, resolved
}

func summarizeFinding(finding inventory.Finding) Finding {
	return Finding{
		Kind:        finding.Kind,
		Fingerprint: finding.Fingerprint,
		Names:       append([]string{}, finding.Names...),
		Detail:      finding.Detail,
	}
}

func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Fingerprint != findings[j].Fingerprint {
			return findings[i].Fingerprint < findings[j].Fingerprint
		}
		if findings[i].Kind != findings[j].Kind {
			return findings[i].Kind < findings[j].Kind
		}
		return findings[i].Detail < findings[j].Detail
	})
}

func compareCoverage(old, fresh inventory.Coverage) Coverage {
	oldStatus := map[string]string{}
	for _, source := range old.Sources {
		oldStatus[source.Name] = source.Status
	}
	newStatus := map[string]string{}
	for _, source := range fresh.Sources {
		newStatus[source.Name] = source.Status
	}
	names := map[string]bool{}
	for name := range oldStatus {
		names[name] = true
	}
	for name := range newStatus {
		names[name] = true
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	changed := []SourceChange{}
	for _, name := range ordered {
		if oldStatus[name] != newStatus[name] {
			changed = append(changed, SourceChange{Name: name, Old: oldStatus[name], New: newStatus[name]})
		}
	}
	return Coverage{
		OldRatio:          old.Ratio,
		NewRatio:          fresh.Ratio,
		CoverageDecreased: fresh.Ratio < old.Ratio,
		ChangedSources:    changed,
	}
}
