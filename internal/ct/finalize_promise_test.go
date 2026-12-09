package ct

import (
	"fmt"
	"testing"
	"time"
)

// TestFinalizeTruncationFlagMatchesTheLimit pins the promise that the
// truncation flag reports that more records were available than the limit
// permits: a result set that exactly fills the limit is not truncated, and
// one record beyond the limit is. The flag is what writes the SCD-0006
// warning, so a result set that fits exactly must not raise it. See
// docs/diagnostics/SCD-0006.md ("More matching certificate records were
// available than the configured result limit permits") and docs/cli/ct.md
// ("--max-results N limits output to 1000 certificates by default").
func TestFinalizeTruncationFlagMatchesTheLimit(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	build := func(count int) []Certificate {
		certificates := make([]Certificate, 0, count)
		for index := 0; index < count; index++ {
			certificates = append(certificates, Certificate{
				Fingerprint:  fmt.Sprintf("fingerprint-%02d", index),
				NotBefore:    start,
				NotAfter:     start.Add(24 * time.Hour),
				SubjectNames: []string{fmt.Sprintf("host-%02d.example", index)},
			})
		}
		return certificates
	}
	tests := []struct {
		name         string
		count        int
		maximum      int
		wantTruncate bool
		wantKept     int
	}{
		{"below the limit", 2, 3, false, 2},
		{"exactly the limit", 3, 3, false, 3},
		{"one record beyond the limit", 4, 3, true, 3},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, truncated := Finalize(build(test.count), start, true, test.maximum)
			if truncated != test.wantTruncate {
				t.Fatalf("truncated = %v, want %v", truncated, test.wantTruncate)
			}
			if len(got) != test.wantKept {
				t.Fatalf("kept %d certificates, want %d", len(got), test.wantKept)
			}
		})
	}
}

// TestFinalizeDedupFallsBackToIssuerSerialAndNotBefore pins the promise that
// a record without a fingerprint and without a dedup key is identified by its
// issuer, its serial number and its not_before: records that differ in any of
// the three are different issuances and are all kept, records that agree on
// all three are the same issuance and collapse to one. A fallback that used
// only the issuer and the serial number would drop a record that was issued
// again under the same serial. See docs/cli/ct.md ("Cert Spotter entries
// deduplicate by cert_sha256. Because crt.sh JSON supplies no certificate
// SHA-256, crt.sh entries deduplicate by (issuer_ca_id, serial_number) and
// keep fingerprint_sha256 empty") and docs/adr/0003-ct-sources.md.
func TestFinalizeDedupFallsBackToIssuerSerialAndNotBefore(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.Add(24 * time.Hour)
	base := Certificate{Issuer: "Example CA", Serial: "A", NotBefore: start, NotAfter: end}
	tests := []struct {
		name  string
		other Certificate
		want  int
	}{
		{"a different issuer", Certificate{Issuer: "Other CA", Serial: "A", NotBefore: start, NotAfter: end}, 2},
		{"a different serial", Certificate{Issuer: "Example CA", Serial: "B", NotBefore: start, NotAfter: end}, 2},
		{"a different not before", Certificate{Issuer: "Example CA", Serial: "A", NotBefore: start.Add(time.Hour), NotAfter: end}, 2},
		{"the same issuer, serial and not before", Certificate{Issuer: "Example CA", Serial: "A", NotBefore: start, NotAfter: end}, 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, _ := Finalize([]Certificate{base, test.other}, start, true, 0)
			if len(got) != test.want {
				t.Fatalf("kept %d certificates, want %d", len(got), test.want)
			}
		})
	}
}
