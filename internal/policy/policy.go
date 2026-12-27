// Package policy encodes the dated certificate lifetime and domain validation
// (DCV) reuse limits from the CA/Browser Forum Baseline Requirements and the
// SC-081 phased schedule. It is pure: it never reads a clock and performs no
// I/O, so a fixed instant fully determines its output.
package policy

import "time"

// Effective dates of the SC-081 validity and DCV-reuse steps.
//
// Source: CA/Browser Forum Baseline Requirements, SC-081v3 (adopted 2025),
// codified in version 2.3.1 (4 October 2026). Confirmed on 2026-10-20:
// section 6.3.2 caps the validity of a Subscriber Certificate at 398 days
// before 2026-03-15, 200 days from 2026-03-15, 100 days from 2027-03-15 and
// 47 days from 2029-03-15, and that cap applies by issuance date. Section
// 4.2.1 allows domain name and IP address validation to be reused for 398
// days before 2026-03-15, 200 days from 2026-03-15, 100 days from
// 2027-03-15 and 10 days from 2029-03-15, and allows subject identity
// information to be reused for 398 days from 2026-03-15.
//
// Validity before 2026, checked on 2026-12-27 against BR 2.0.8 (CA/Browser
// Forum, 2024, https://cabforum.org/working-groups/server/baseline-requirements/documents/CA-Browser-Forum-TLS-BR-2.0.8-redlined.pdf):
//   - section 1.2.2 (Relevant Dates): 39 months from 2015-04-01; 825 days from
//     2018-03-01 (ballot 193, https://cabforum.org/2017/03/17/ballot-193-825-day-certificate-lifetimes/);
//     398 days from 2020-09-01 (section 6.3.2, the "SHOULD NOT > 397, MUST NOT >
//     398" text). The 2020-09-01 date is also in ballot SC31
//     (github.com/cabforum/servercert/pull/195).
//   - 39 months is modeled as 1186 days, a calendar approximation. The table has
//     no entry before 2015-04-01, so earlier dates also get 1186; the limit that
//     applied before 2015-04-01 is not modeled.
//
// The 2026-2029 steps are sourced in the BR 2.3.1 paragraph above.
var (
	// Effective200Days is when the 200/200-day limits take effect.
	Effective200Days = time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC)
	// Effective100Days is when the 100/100-day limits take effect.
	Effective100Days = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	// Effective47Days is when the 47-day validity and 10-day DCV reuse limits
	// take effect.
	Effective47Days = time.Date(2029, 3, 15, 0, 0, 0, 0, time.UTC)
)

// Limits are the maximum certificate validity and DCV reuse in whole days.
type Limits struct {
	MaxValidityDays int
	DCVReuseDays    int
}

// schedule is ordered by effective date; the first entry is the pre-2026 base.
var schedule = []struct {
	effective time.Time
	limits    Limits
}{
	{time.Time{}, Limits{MaxValidityDays: 1186, DCVReuseDays: 825}},
	{time.Date(2018, 3, 1, 0, 0, 0, 0, time.UTC), Limits{MaxValidityDays: 825, DCVReuseDays: 825}},
	{time.Date(2020, 9, 1, 0, 0, 0, 0, time.UTC), Limits{MaxValidityDays: 398, DCVReuseDays: 825}},
	// Ballot SC42: DCV reuse drops from 825 to 398 days.
	{time.Date(2021, 10, 1, 0, 0, 0, 0, time.UTC), Limits{MaxValidityDays: 398, DCVReuseDays: 398}},
	{Effective200Days, Limits{MaxValidityDays: 200, DCVReuseDays: 200}},
	{Effective100Days, Limits{MaxValidityDays: 100, DCVReuseDays: 100}},
	{Effective47Days, Limits{MaxValidityDays: 47, DCVReuseDays: 10}},
}

// LimitsAt returns the limits in force at instant t.
func LimitsAt(t time.Time) Limits {
	result := schedule[0].limits
	for _, step := range schedule {
		if !t.Before(step.effective) {
			result = step.limits
		}
	}
	return result
}

// MaxValidityAt returns the maximum certificate validity in days at t.
func MaxValidityAt(t time.Time) int { return LimitsAt(t).MaxValidityDays }

// DCVReuseAt returns the maximum domain validation reuse period in days at t.
func DCVReuseAt(t time.Time) int { return LimitsAt(t).DCVReuseDays }

// NextStepAfter returns the first schedule step strictly after t. ok is false
// when t is at or after the last step, so there is no future limit.
func NextStepAfter(t time.Time) (time.Time, Limits, bool) {
	for _, step := range schedule {
		if step.effective.After(t) {
			return step.effective, step.limits, true
		}
	}
	return time.Time{}, Limits{}, false
}

// Assessment is the per-certificate policy evaluation. Field names and JSON
// tags are part of the stable output contract.
type Assessment struct {
	MaxValidityAtIssuanceDays int    `json:"max_validity_at_issuance_days"`
	CompliantAtIssuance       bool   `json:"compliant_at_issuance"`
	NextLimitDays             int    `json:"next_limit_days"`
	NextLimitEffective        string `json:"next_limit_effective"`
	FitsNextLimit             bool   `json:"fits_next_limit"`
}

// Assess evaluates one certificate against the dated validity limits.
//
// compliant_at_issuance is true when the exact lifetime (notAfter - notBefore)
// is at or below the maximum validity in force at issuance.
// fits_next_limit is true when the lifetime also fits the next scheduled
// limit; when no further step exists it equals compliant_at_issuance and
// next_limit_effective is "".
func Assess(notBefore, notAfter time.Time) Assessment {
	if notBefore.IsZero() || notAfter.IsZero() || notAfter.Before(notBefore) {
		return Assessment{}
	}
	maxAtIssuance := MaxValidityAt(notBefore)
	compliant := withinDays(notBefore, notAfter, maxAtIssuance)

	assessment := Assessment{
		MaxValidityAtIssuanceDays: maxAtIssuance,
		CompliantAtIssuance:       compliant,
		NextLimitDays:             maxAtIssuance,
		FitsNextLimit:             compliant,
	}
	if effective, limits, ok := NextStepAfter(notBefore); ok {
		assessment.NextLimitDays = limits.MaxValidityDays
		assessment.NextLimitEffective = effective.UTC().Format(time.RFC3339)
		assessment.FitsNextLimit = withinDays(notBefore, notAfter, limits.MaxValidityDays)
	}
	return assessment
}

// withinDays reports whether notAfter is at most days after notBefore without
// subtracting the certificate dates, so long lifetimes cannot saturate
// time.Duration.
func withinDays(notBefore, notAfter time.Time, days int) bool {
	return !notAfter.After(notBefore.Add(time.Duration(days) * 24 * time.Hour))
}

// LifetimeDays returns the complete 24-hour periods between notBefore and
// notAfter. It uses Unix seconds so a lifetime longer than time.Duration can
// represent does not saturate.
func LifetimeDays(notBefore, notAfter time.Time) int {
	seconds := notAfter.Unix() - notBefore.Unix()
	if notAfter.Nanosecond() < notBefore.Nanosecond() {
		seconds--
	}
	return int(seconds / (24 * 60 * 60))
}
