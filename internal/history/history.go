// Package history groups Certificate Transparency records into renewal
// history evidence. It is pure: it performs no I/O and reads no clock, and it
// never states a renewal mode. See docs/adr/0014-renewal-history.md.
package history

import (
	"math"
	"sort"
	"strings"
	"time"

	"github.com/HarnageaGabriel/scadenza/internal/ct"
	"github.com/HarnageaGabriel/scadenza/internal/diag"
	"github.com/HarnageaGabriel/scadenza/internal/policy"
	"github.com/HarnageaGabriel/scadenza/internal/renewal"
)

// SchemaVersion is the schema_version of a history document.
const SchemaVersion = "scadenza.history/v1"

// Source depth values: whether the source can return expired certificates.
const (
	// SourceDepthUnexpiredOnly means the records cover only unexpired
	// certificates, so issuances older than the current certificate are
	// missing.
	SourceDepthUnexpiredOnly = "unexpired-only"
	// SourceDepthIncludesExpired means the records may include expired
	// certificates.
	SourceDepthIncludesExpired = "includes-expired"
)

// Options are the query facts that are not Certificate Transparency records.
type Options struct {
	Domain         string
	SourcesUsed    []string
	IncludeExpired bool
	Truncated      bool
	Diagnostics    []diag.Diagnostic
}

// Document is the stable scadenza.history/v1 JSON envelope.
type Document struct {
	SchemaVersion string            `json:"schema_version"`
	GeneratedAt   time.Time         `json:"generated_at"`
	Domain        string            `json:"domain"`
	SourceDepth   string            `json:"source_depth"`
	SourcesUsed   []string          `json:"sources_used"`
	Groups        []Group           `json:"groups"`
	Truncated     bool              `json:"truncated"`
	Diagnostics   []diag.Diagnostic `json:"diagnostics"`
}

// Group is the renewal history of one exact SAN set.
type Group struct {
	Names               []string  `json:"names"`
	Issuers             []string  `json:"issuers"`
	Issuances           int       `json:"issuances"`
	FirstNotBefore      time.Time `json:"first_not_before"`
	LastNotBefore       time.Time `json:"last_not_before"`
	CurrentLifetimeDays int       `json:"current_lifetime_days"`
	IntervalsDays       []int     `json:"intervals_days"`
	MedianIntervalDays  int       `json:"median_interval_days"`
	Regular             *bool     `json:"regular,omitempty"`
}

// Build groups the records by exact SAN set and computes the history evidence
// for each group. Issuances are de-duplicated by issuance identity and
// collapsed with the 24h window of the ADR 0011 cadence inference.
func Build(records []ct.Certificate, opts Options, now time.Time) Document {
	document := Document{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   now.UTC(),
		Domain:        opts.Domain,
		SourceDepth:   sourceDepth(opts),
		SourcesUsed:   append([]string{}, opts.SourcesUsed...),
		Groups:        []Group{},
		Truncated:     opts.Truncated,
		Diagnostics:   append([]diag.Diagnostic{}, opts.Diagnostics...),
	}
	buckets := map[string]*bucket{}
	for _, record := range records {
		if record.NotBefore.IsZero() {
			continue
		}
		names := normalizedNames(record.SubjectNames)
		if len(names) == 0 {
			continue
		}
		key := strings.Join(names, "\x00")
		group, ok := buckets[key]
		if !ok {
			group = &bucket{names: names}
			buckets[key] = group
		}
		group.records = append(group.records, record)
	}
	for _, group := range buckets {
		document.Groups = append(document.Groups, buildGroup(group, now))
	}
	sort.SliceStable(document.Groups, func(i, j int) bool {
		left, right := document.Groups[i], document.Groups[j]
		if !left.LastNotBefore.Equal(right.LastNotBefore) {
			return left.LastNotBefore.After(right.LastNotBefore)
		}
		return groupKey(left.Names) < groupKey(right.Names)
	})
	return document
}

type bucket struct {
	names   []string
	records []ct.Certificate
}

func buildGroup(bucket *bucket, now time.Time) Group {
	issuances := make([]renewal.Issuance, 0, len(bucket.records))
	issuerSet := map[string]bool{}
	seen := map[string]bool{}
	raw := make([]time.Time, 0, len(bucket.records))
	unique := make([]ct.Certificate, 0, len(bucket.records))
	for _, record := range bucket.records {
		issuance := renewal.Issuance{
			Names:       record.SubjectNames,
			NotBefore:   record.NotBefore,
			Issuer:      record.Issuer,
			Fingerprint: record.Fingerprint,
			Serial:      record.Serial,
		}
		issuances = append(issuances, issuance)
		if issuer := strings.TrimSpace(record.Issuer); issuer != "" {
			issuerSet[issuer] = true
		}
		identity := renewal.IssuanceIdentity(issuance)
		if seen[identity] {
			continue
		}
		seen[identity] = true
		raw = append(raw, record.NotBefore)
		unique = append(unique, record)
	}
	instants := renewal.CollapseNearbyIssuances(raw, renewal.InferredIssuanceGap)
	representatives := representativeRecords(unique, instants)
	issuers := make([]string, 0, len(issuerSet))
	for issuer := range issuerSet {
		issuers = append(issuers, issuer)
	}
	sort.Strings(issuers)

	group := Group{
		Names:          append([]string{}, bucket.names...),
		Issuers:        issuers,
		Issuances:      len(instants),
		FirstNotBefore: instants[0].UTC(),
		LastNotBefore:  instants[len(instants)-1].UTC(),
		IntervalsDays:  []int{},
	}
	latest := representatives[len(representatives)-1]
	if latest.NotAfter.After(latest.NotBefore) {
		group.CurrentLifetimeDays = policy.LifetimeDays(latest.NotBefore, latest.NotAfter)
	}
	for index := 1; index < len(instants); index++ {
		group.IntervalsDays = append(group.IntervalsDays, int(math.Round(instants[index].Sub(instants[index-1]).Hours()/24)))
	}
	if median, ok := renewal.MedianIntervalDays(instants); ok {
		group.MedianIntervalDays = median
	}
	if len(instants) >= 2 {
		regular := renewal.CadenceAccepted(renewal.Input{
			Names:     bucket.names,
			NotBefore: latest.NotBefore,
			NotAfter:  latest.NotAfter,
			CT:        issuances,
			HasCT:     true,
			Now:       now,
		})
		group.Regular = &regular
	}
	return group
}

func representativeRecords(records []ct.Certificate, instants []time.Time) []ct.Certificate {
	representatives := make([]ct.Certificate, len(instants))
	for index, instant := range instants {
		var latest ct.Certificate
		found := false
		for _, record := range records {
			if record.NotBefore.Before(instant) || record.NotBefore.Sub(instant) >= renewal.InferredIssuanceGap {
				continue
			}
			if !found || record.NotBefore.After(latest.NotBefore) ||
				(record.NotBefore.Equal(latest.NotBefore) && record.NotAfter.After(latest.NotAfter)) {
				latest = record
				found = true
			}
		}
		representatives[index] = latest
	}
	return representatives
}

func normalizedNames(values []string) []string {
	set := map[string]bool{}
	for _, value := range values {
		if normalized := renewal.NormalizeName(value); normalized != "" {
			set[normalized] = true
		}
	}
	names := make([]string, 0, len(set))
	for name := range set {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func groupKey(names []string) string {
	return strings.Join(names, "\x00")
}

func sourceDepth(opts Options) string {
	if !opts.IncludeExpired {
		return SourceDepthUnexpiredOnly
	}
	for _, source := range opts.SourcesUsed {
		if source == "certspotter" {
			return SourceDepthUnexpiredOnly
		}
	}
	return SourceDepthIncludesExpired
}
