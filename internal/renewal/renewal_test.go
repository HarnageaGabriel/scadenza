package renewal

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/HarnageaGabriel/scadenza/internal/policy"
)

func at(value string) time.Time {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		panic(err)
	}
	return parsed
}

// inputAt builds an Input for a certificate valid from notBefore to notAfter
// with the M4a policy assessment already computed.
func inputAt(notBefore, notAfter string, now string) Input {
	start, end := at(notBefore), at(notAfter)
	return Input{
		Names:     []string{"example.com"},
		NotBefore: start,
		NotAfter:  end,
		Policy:    policy.Assess(start, end),
		Now:       at(now),
	}
}

func hasEvidence(classification Classification, source, fact, value string) bool {
	for _, item := range classification.Evidence {
		if item.Source == source && item.Fact == fact && item.Value == value {
			return true
		}
	}
	return false
}

func hasRisk(classification Classification, kind string) (Risk, bool) {
	for _, risk := range classification.Risks {
		if risk.Kind == kind {
			return risk, true
		}
	}
	return Risk{}, false
}

// TestClassifyModeAndHealth is a table test. Each case cites the documented
// source of the rule it exercises.
func TestClassifyModeAndHealth(t *testing.T) {
	cases := []struct {
		name       string
		mutate     func(*Input)
		wantMode   Mode
		wantHealth Health
		wantRisk   string
		source     string
	}{
		{
			name: "cert-manager auto-renew health is a baseline",
			// Source: https://cert-manager.io/docs/usage/certificate/ (status.renewalTime is when renewal is attempted; Ready condition)
			mutate: func(in *Input) {
				in.Manager = &Manager{IssuerType: "acme", ACMEServer: "https://acme-v02.api.letsencrypt.org/directory", Ready: "True", RenewalTime: "2026-03-01T00:00:00Z", StatusNotAfter: "2026-04-01T00:00:00Z"}
			},
			wantMode:   ModeAutomatic,
			wantHealth: HealthHealthy,
		},
		{
			name:       "Readable cert-manager facts alone are configured, no signal yet",
			mutate:     func(in *Input) { in.Manager = &Manager{IssuerType: "acme"} },
			wantMode:   ModeAutomatic,
			wantHealth: HealthConfigured,
		},
		{
			name: "Ready=False is degraded",
			mutate: func(in *Input) {
				in.Manager = &Manager{IssuerType: "acme", Ready: "False", ReadyReason: "ACMEChallengeFailed"}
			},
			wantMode:   ModeAutomatic,
			wantHealth: HealthDegraded,
			wantRisk:   KindRenewalDegraded,
		},
		{
			name: "renewalTime overdue by more than an hour is degraded",
			mutate: func(in *Input) {
				in.Manager = &Manager{IssuerType: "acme", Ready: "True", RenewalTime: "2026-01-31T00:00:00Z", StatusNotAfter: "2026-04-01T00:00:00Z"}
			},
			wantMode:   ModeAutomatic,
			wantHealth: HealthDegraded,
			wantRisk:   KindRenewalDegraded,
		},
		{
			name: "status.notAfter passed is degraded",
			mutate: func(in *Input) {
				in.Manager = &Manager{IssuerType: "acme", Ready: "True", StatusNotAfter: "2026-01-15T00:00:00Z"}
			},
			wantMode:   ModeAutomatic,
			wantHealth: HealthDegraded,
			wantRisk:   KindRenewalDegraded,
		},
		{
			name: "external issuer still renews automatically but health is capped",
			mutate: func(in *Input) {
				in.Manager = &Manager{IssuerType: "external", Ready: "True", RenewalTime: "2026-03-01T00:00:00Z", StatusNotAfter: "2026-04-01T00:00:00Z"}
			},
			wantMode:   ModeAutomatic,
			wantHealth: HealthConfigured,
		},
		{
			name:       "annotated TLS secret is automatic and configured",
			mutate:     func(in *Input) { in.HasKube = true; in.Secrets = []Secret{{CertificateName: "shop-web"}} },
			wantMode:   ModeAutomatic,
			wantHealth: HealthConfigured,
		},
		{
			name:       "unmanaged TLS secret is unknown, never manual",
			mutate:     func(in *Input) { in.HasKube = true; in.Secrets = []Secret{{}} },
			wantMode:   ModeUnknown,
			wantHealth: HealthUnknown,
		},
		{
			name:       "CT-only is unknown, never manual",
			mutate:     func(in *Input) { in.HasCT = true },
			wantMode:   ModeUnknown,
			wantHealth: HealthUnknown,
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			in := inputAt("2026-01-01T00:00:00Z", "2026-04-01T00:00:00Z", "2026-02-01T00:00:00Z")
			test.mutate(&in)
			got := Classify(in)
			if got.Mode != test.wantMode || got.Health != test.wantHealth {
				t.Fatalf("mode/health = %s/%s, want %s/%s (evidence %v)", got.Mode, got.Health, test.wantMode, test.wantHealth, got.Evidence)
			}
			if test.wantRisk != "" {
				if _, ok := hasRisk(got, test.wantRisk); !ok {
					t.Fatalf("missing risk %s in %v", test.wantRisk, got.Risks)
				}
			}
		})
	}
}

// TestClassifyNeverInfersWithoutEvidence pins the ADR 0006 decision 5 rule:
// missing evidence is unknown, with the fact that proves why.
func TestClassifyNeverInfersWithoutEvidence(t *testing.T) {
	in := inputAt("2026-01-01T00:00:00Z", "2026-04-01T00:00:00Z", "2026-02-01T00:00:00Z")
	in.HasCT, in.HasLive = true, true
	got := Classify(in)
	if got.Mode != ModeUnknown {
		t.Fatalf("mode = %s, want unknown", got.Mode)
	}
	if !hasEvidence(got, SourceCT, FactNoManagingController, "true") {
		t.Fatalf("missing no-managing-controller-found evidence: %v", got.Evidence)
	}

	secret := inputAt("2026-01-01T00:00:00Z", "2026-04-01T00:00:00Z", "2026-02-01T00:00:00Z")
	secret.HasKube = true
	secret.Secrets = []Secret{{}}
	got = Classify(secret)
	if got.Mode != ModeUnknown || !hasEvidence(got, SourceKubeSecret, FactNoManagingController, "true") {
		t.Fatalf("unmanaged secret = %+v", got)
	}
}

// TestClassifyManualRequiresDeclaration pins the only positive evidence for
// manual renewal (ADR 0006 decision 5): a scadenza.yaml declaration, and later
// Key Vault EmailContacts-only policies (M5).
func TestClassifyManualRequiresDeclaration(t *testing.T) {
	in := inputAt("2026-06-01T00:00:00Z", "2027-06-01T00:00:00Z", "2026-07-01T00:00:00Z")
	in.DeclaredMode = ModeManual
	got := Classify(in)
	if got.Mode != ModeManual || got.Health != HealthUnknown {
		t.Fatalf("mode/health = %s/%s, want manual/unknown", got.Mode, got.Health)
	}
	if !hasEvidence(got, SourceConfig, FactRenewalModeDeclared, "manual") {
		t.Fatalf("missing config evidence: %v", got.Evidence)
	}
	risk, ok := hasRisk(got, KindManualRenewalAfterLimit)
	if !ok || risk.Effective != "2027-03-15T00:00:00Z" {
		t.Fatalf("manual renewal risk = %+v ok=%v", risk, ok)
	}
}

// TestClassifyConfigRisks covers the ADR 0006 decision 6 findings.
func TestClassifyConfigRisks(t *testing.T) {
	cases := []struct {
		name          string
		notBefore     string
		notAfter      string
		now           string
		manager       *Manager
		wantKind      string
		wantEffective string
		wantAbsent    bool
	}{
		{
			// Source: https://cert-manager.io/docs/usage/certificate/ (spec.duration must be greater than spec.renewBefore)
			name:      "renewBefore at the lifetime renews in a loop now",
			notBefore: "2026-01-01T00:00:00Z", notAfter: "2026-04-01T00:00:00Z", now: "2026-02-01T00:00:00Z",
			manager:  &Manager{IssuerType: "acme", RenewBefore: "2400h0m0s"},
			wantKind: KindRenewBeforeExceedsLifetime,
		},
		{
			name:      "renewBefore reaches the next CA/B limit",
			notBefore: "2026-01-01T00:00:00Z", notAfter: "2026-09-08T00:00:00Z", now: "2026-02-01T00:00:00Z",
			manager:  &Manager{IssuerType: "acme", RenewBefore: "4800h0m0s"},
			wantKind: KindRenewBeforeLoopAtNextLimit, wantEffective: "2026-03-15T00:00:00Z",
		},
		{
			// Source: https://letsencrypt.org/2025/12/02/from-90-to-45 (the 64-day step date announced on 2025-12-02, confirmed against the post on 2026-10-20)
			name:      "renewBefore reaches the next Let's Encrypt lifetime",
			notBefore: "2026-06-01T00:00:00Z", notAfter: "2026-08-30T00:00:00Z", now: "2026-06-02T00:00:00Z",
			manager:  &Manager{IssuerType: "acme", ACMEServer: "https://acme-v02.api.letsencrypt.org/directory", RenewBefore: "1680h0m0s"},
			wantKind: KindRenewBeforeLoopAtNextLimit, wantEffective: "2027-02-10T00:00:00Z",
		},
		{
			name:      "duration over the next limit for a public ACME CA",
			notBefore: "2026-06-01T00:00:00Z", notAfter: "2026-08-30T00:00:00Z", now: "2026-06-02T00:00:00Z",
			manager:  &Manager{IssuerType: "acme", ACMEServer: "https://acme-v02.api.letsencrypt.org/directory", Duration: "3000h0m0s"},
			wantKind: KindDurationExceedsNextLimit, wantEffective: "2027-03-15T00:00:00Z",
		},
		{
			name:      "unknown ACME server produces no duration finding",
			notBefore: "2026-06-01T00:00:00Z", notAfter: "2026-08-30T00:00:00Z", now: "2026-06-02T00:00:00Z",
			manager:    &Manager{IssuerType: "acme", ACMEServer: "https://acme.internal.example/directory", Duration: "3000h0m0s"},
			wantKind:   KindDurationExceedsNextLimit,
			wantAbsent: true,
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			in := inputAt(test.notBefore, test.notAfter, test.now)
			in.Manager = test.manager
			got := Classify(in)
			risk, ok := hasRisk(got, test.wantKind)
			if test.wantAbsent {
				if ok {
					t.Fatalf("unexpected risk %+v", risk)
				}
				return
			}
			if !ok {
				t.Fatalf("missing risk %s in %v", test.wantKind, got.Risks)
			}
			if test.wantEffective != "" && risk.Effective != test.wantEffective {
				t.Fatalf("effective = %q, want %q", risk.Effective, test.wantEffective)
			}
		})
	}
}

// TestClassifyCadenceEvidence pins that the cadence facts stay evidence when
// the history does not meet the ADR 0011 inference guardrails: these issuances
// intersect the name set but none matches it exactly, so the mode is unknown.
func TestClassifyCadenceEvidence(t *testing.T) {
	in := inputAt("2026-01-01T00:00:00Z", "2026-04-01T00:00:00Z", "2026-02-01T00:00:00Z")
	in.HasCT = true
	in.Names = []string{"example.com", "www.example.com"}
	in.CT = []Issuance{
		{Names: []string{"example.com"}, NotBefore: at("2026-01-01T00:00:00Z")},
		{Names: []string{"www.example.com"}, NotBefore: at("2025-11-02T00:00:00Z")},
		{Names: []string{"example.com"}, NotBefore: at("2025-09-23T00:00:00Z")},
		{Names: []string{"unrelated.example.net"}, NotBefore: at("2025-09-01T00:00:00Z")},
	}
	got := Classify(in)
	if got.Mode != ModeUnknown {
		t.Fatalf("mode = %s, want unknown; this cadence does not meet the ADR 0011 guardrails", got.Mode)
	}
	if !hasEvidence(got, SourceCT, FactCTIssuances365d, "3") {
		t.Fatalf("missing ct-issuances-365d=3: %v", got.Evidence)
	}
	if !hasEvidence(got, SourceCT, FactCTMedianIntervalDays, "50") {
		t.Fatalf("missing ct-median-interval-days=50: %v", got.Evidence)
	}
}

// cadenceHistory builds one issuance per offset, in days before now, each with
// the certificate's exact name set and a distinct identity.
func cadenceHistory(now time.Time, offsets []int) []Issuance {
	issuances := make([]Issuance, 0, len(offsets))
	for index, days := range offsets {
		issuances = append(issuances, Issuance{
			Names:       []string{"example.com"},
			NotBefore:   now.Add(-time.Duration(days) * 24 * time.Hour),
			Issuer:      "CN=Example CA",
			Fingerprint: fmt.Sprintf("fp%d", index),
		})
	}
	return issuances
}

// TestClassifyInfersAutomaticFromCadence pins ADR 0011: a regular, current
// history of exact-name-set issuances classifies a certificate as automatic
// when no other mechanism was found, and every guardrail keeps a weaker history
// unknown. The base certificate lives 90 days, so 85% of its lifetime is 76.5
// days and the regular history renews every 60 days; with a lifetime of at most
// 100 days, two or three issuances 50-75% of the lifetime apart are enough.
func TestClassifyInfersAutomaticFromCadence(t *testing.T) {
	regular := []int{7, 67, 127, 187, 247, 307}
	cases := []struct {
		name          string
		mutate        func(*Input)
		wantMode      Mode
		wantHealth    Health
		wantInferred  bool
		wantIssuances string
	}{
		{
			name:          "six regular recent issuances are automatic, health stays unknown",
			mutate:        func(in *Input) { in.CT = cadenceHistory(in.Now, regular) },
			wantMode:      ModeAutomatic,
			wantHealth:    HealthUnknown,
			wantInferred:  true,
			wantIssuances: "6",
		},
		{
			name: "two CAs issuing the same day each round count once per round",
			mutate: func(in *Input) {
				history := cadenceHistory(in.Now, regular)
				in.CT = append([]Issuance(nil), history...)
				for _, issuance := range history {
					issuance.Issuer = "CN=Other CA"
					issuance.Fingerprint += "b"
					in.CT = append(in.CT, issuance)
				}
			},
			wantMode:      ModeAutomatic,
			wantHealth:    HealthUnknown,
			wantInferred:  true,
			wantIssuances: "6",
		},
		{
			name: "issuances hours apart within a day count as one round",
			mutate: func(in *Input) {
				in.Now = at("2026-04-01T00:00:00Z")
				in.CT = []Issuance{
					{Names: []string{"example.com"}, NotBefore: at("2026-01-01T00:00:00Z"), Issuer: "CN=Example CA"},
					{Names: []string{"example.com"}, NotBefore: at("2026-03-02T00:00:00Z"), Issuer: "CN=Example CA"},
					{Names: []string{"example.com"}, NotBefore: at("2026-03-02T02:00:00Z"), Issuer: "CN=Other CA"},
				}
			},
			wantMode:      ModeAutomatic,
			wantHealth:    HealthUnknown,
			wantInferred:  true,
			wantIssuances: "2",
		},
		{
			name:       "three issuances with an out-of-window interval stay unknown",
			mutate:     func(in *Input) { in.CT = cadenceHistory(in.Now, []int{7, 77, 137}) },
			wantMode:   ModeUnknown,
			wantHealth: HealthUnknown,
		},
		{
			name:          "two issuances 60 days apart with a 90-day lifetime are automatic",
			mutate:        func(in *Input) { in.CT = cadenceHistory(in.Now, []int{7, 67}) },
			wantMode:      ModeAutomatic,
			wantHealth:    HealthUnknown,
			wantInferred:  true,
			wantIssuances: "2",
		},
		{
			name:       "two issuances 89 days apart stay unknown",
			mutate:     func(in *Input) { in.CT = cadenceHistory(in.Now, []int{1, 90}) },
			wantMode:   ModeUnknown,
			wantHealth: HealthUnknown,
		},
		{
			name:       "two issuances 10 days apart stay unknown",
			mutate:     func(in *Input) { in.CT = cadenceHistory(in.Now, []int{1, 11}) },
			wantMode:   ModeUnknown,
			wantHealth: HealthUnknown,
		},
		{
			name: "two issuances with a 200-day lifetime stay unknown",
			mutate: func(in *Input) {
				in.NotAfter = in.NotBefore.Add(200 * 24 * time.Hour)
				in.CT = cadenceHistory(in.Now, []int{20, 140})
			},
			wantMode:   ModeUnknown,
			wantHealth: HealthUnknown,
		},
		{
			name:       "a stale pair stays unknown",
			mutate:     func(in *Input) { in.CT = cadenceHistory(in.Now, []int{80, 140}) },
			wantMode:   ModeUnknown,
			wantHealth: HealthUnknown,
		},
		{
			name:       "three issuances with one interval below the window stay unknown",
			mutate:     func(in *Input) { in.CT = cadenceHistory(in.Now, []int{5, 65, 80}) },
			wantMode:   ModeUnknown,
			wantHealth: HealthUnknown,
		},
		{
			name:       "an interval at expiry is not renewal before expiry",
			mutate:     func(in *Input) { in.CT = cadenceHistory(in.Now, []int{1, 91, 181, 271}) },
			wantMode:   ModeUnknown,
			wantHealth: HealthUnknown,
		},
		{
			name:       "irregular intervals stay unknown",
			mutate:     func(in *Input) { in.CT = cadenceHistory(in.Now, []int{7, 67, 127, 157, 217, 277}) },
			wantMode:   ModeUnknown,
			wantHealth: HealthUnknown,
		},
		{
			name:       "a history that stopped stays unknown",
			mutate:     func(in *Input) { in.CT = cadenceHistory(in.Now, []int{80, 140, 200, 260, 320}) },
			wantMode:   ModeUnknown,
			wantHealth: HealthUnknown,
		},
		{
			name: "mixed name sets stay unknown",
			mutate: func(in *Input) {
				in.CT = cadenceHistory(in.Now, regular)
				for index := range in.CT {
					if index%2 == 1 {
						in.CT[index].Names = []string{"example.com", "www.example.com"}
					}
				}
			},
			wantMode:   ModeUnknown,
			wantHealth: HealthUnknown,
		},
		{
			name: "declared manual wins over the cadence",
			mutate: func(in *Input) {
				in.CT = cadenceHistory(in.Now, regular)
				in.DeclaredMode = ModeManual
			},
			wantMode:   ModeManual,
			wantHealth: HealthUnknown,
		},
		{
			name: "cert-manager keeps its own evidence",
			mutate: func(in *Input) {
				in.CT = cadenceHistory(in.Now, regular)
				in.Manager = &Manager{IssuerType: "acme"}
			},
			wantMode:   ModeAutomatic,
			wantHealth: HealthConfigured,
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			in := inputAt("2026-01-01T00:00:00Z", "2026-04-01T00:00:00Z", "2026-02-01T00:00:00Z")
			in.HasCT = true
			test.mutate(&in)
			got := Classify(in)
			if got.Mode != test.wantMode || got.Health != test.wantHealth {
				t.Fatalf("mode/health = %s/%s, want %s/%s (evidence %v)", got.Mode, got.Health, test.wantMode, test.wantHealth, got.Evidence)
			}
			if test.wantInferred {
				for _, want := range []struct{ fact, value string }{
					{FactCTCadenceIssuances, test.wantIssuances},
					{FactCTCadenceMedianIntervalDays, "60"},
					{FactCTCadenceLifetimeDays, "90"},
					{FactCTCadenceInferred, "automatic"},
				} {
					if !hasEvidence(got, SourceCT, want.fact, want.value) {
						t.Fatalf("missing %s=%s: %v", want.fact, want.value, got.Evidence)
					}
				}
				return
			}
			if hasFact(got, SourceCT, FactCTCadenceInferred) {
				t.Fatalf("unexpected ct-cadence-inferred: %v", got.Evidence)
			}
		})
	}
}

// TestClassifyIsDeterministic checks the evidence and risks are sorted, so the
// same input gives byte-identical output.
func TestClassifyIsDeterministic(t *testing.T) {
	in := inputAt("2026-01-01T00:00:00Z", "2026-04-01T00:00:00Z", "2026-02-01T00:00:00Z")
	in.Manager = &Manager{IssuerType: "acme", Ready: "False", RenewBefore: "2400h0m0s", Duration: "3000h0m0s", ACMEServer: "https://acme-v02.api.letsencrypt.org/directory"}
	in.DeclaredMode = ModeManual
	first, second := Classify(in), Classify(in)
	if len(first.Evidence) != len(second.Evidence) || len(first.Risks) != len(second.Risks) {
		t.Fatalf("unstable lengths: %+v vs %+v", first, second)
	}
	for index := range first.Evidence {
		if first.Evidence[index] != second.Evidence[index] {
			t.Fatalf("evidence not deterministic at %d", index)
		}
	}
	for index := range first.Risks {
		if first.Risks[index] != second.Risks[index] {
			t.Fatalf("risks not deterministic at %d", index)
		}
	}
	// An automatic mechanism wins over the config declaration.
	if first.Mode != ModeAutomatic {
		t.Fatalf("mode = %s, want automatic (Certificate owns the renewal loop)", first.Mode)
	}
}

func TestSummarizeOwners(t *testing.T) {
	certificates := []OwnerCertificate{
		{Owners: []Owner{{Value: "team-web", Source: "label"}}, Mode: ModeAutomatic, Health: HealthHealthy},
		{Owners: []Owner{{Value: "team-web", Source: "label"}}, Mode: ModeAutomatic, Health: HealthDegraded},
		{Owners: []Owner{{Value: "team-db", Source: "mapping-file"}}, Mode: ModeManual, Health: HealthUnknown},
		{Owners: nil, Mode: ModeUnknown, Health: HealthUnknown},
	}
	got := SummarizeOwners(certificates)
	if len(got) != 3 {
		t.Fatalf("owners = %d, want 3: %+v", len(got), got)
	}
	if got[0].Owner != unownedOwner || got[0].Certificates != 1 || got[0].Unknown != 1 {
		t.Fatalf("unowned bucket = %+v", got[0])
	}
	web := got[1]
	if web.Owner != "team-db" || web.Manual != 1 || web.ManualRenewalsPerYear.Days100 != 4 || web.ManualRenewalsPerYear.Days47 != 8 {
		t.Fatalf("manual bucket = %+v", web)
	}
	team := got[2]
	if team.Owner != "team-web" || team.Certificates != 2 || team.Automatic != 2 || team.Degraded != 1 || team.OwnerSource != "label" {
		t.Fatalf("web bucket = %+v", team)
	}
}

func TestRenewalsPerYear(t *testing.T) {
	cases := map[int]int{200: 2, 100: 4, 47: 8, 90: 5, 0: 0}
	for days, want := range cases {
		if got := renewalsPerYear(days); got != want {
			t.Errorf("renewalsPerYear(%d) = %d, want %d", days, got, want)
		}
	}
}

func TestDirectoryHost(t *testing.T) {
	cases := map[string]string{
		"https://acme-v02.api.letsencrypt.org/directory": "acme-v02.api.letsencrypt.org",
		"acme-v02.api.letsencrypt.org":                   "acme-v02.api.letsencrypt.org",
		"":                                               "",
	}
	for server, want := range cases {
		if got := directoryHost(server); got != want {
			t.Errorf("directoryHost(%q) = %q, want %q", server, got, want)
		}
	}
	if Classify(Input{Now: at("2026-02-01T00:00:00Z")}).Mode != ModeUnknown {
		t.Fatal("expected unknown mode for empty input")
	}
}

func TestPublicACMECAHosts(t *testing.T) {
	want := map[string]string{
		"acme-v02.api.letsencrypt.org": "Let's Encrypt",
		"acme.zerossl.com":             "ZeroSSL",
		"dv.acme-v02.api.pki.goog":     "Google Trust Services",
		"api.buypass.com":              "Buypass",
	}
	if len(publicACMECA) != len(want) {
		t.Fatalf("publicACMECA has %d hosts, want %d", len(publicACMECA), len(want))
	}
	for host, ca := range want {
		if got := publicACMECA[host]; got != ca {
			t.Errorf("publicACMECA[%q] = %q, want %q", host, got, ca)
		}
	}
	for server, host := range map[string]string{
		"https://acme.zerossl.com/v2/DV90":           "acme.zerossl.com",
		"https://dv.acme-v02.api.pki.goog/directory": "dv.acme-v02.api.pki.goog",
		"https://api.buypass.com/acme/directory":     "api.buypass.com",
	} {
		if _, known := publicACMECA[directoryHost(server)]; !known || directoryHost(server) != host {
			t.Errorf("directoryHost(%q) = %q, not a known public CA host", server, directoryHost(server))
		}
	}
}

// TestClassifyKeyVaultEvidence cites Microsoft Learn for every rule.
func TestClassifyKeyVaultEvidence(t *testing.T) {
	days := func(value int) *int { return &value }
	months := func(value int) *int { return &value }
	percentage := func(value int) *int { return &value }
	cases := []struct {
		name       string
		keyVault   *KeyVault
		wantMode   Mode
		wantHealth Health
		wantFact   string
		wantRisk   string
		docsURL    string
	}{
		{
			name: "AutoRenew integrated CA is automatic configured",
			keyVault: &KeyVault{
				Issuer:          "DigiCert",
				ValidityMonths:  months(12),
				LifetimeActions: []LifetimeAction{{Type: "AutoRenew", DaysBeforeExpiry: days(30)}},
			},
			wantMode:   ModeAutomatic,
			wantHealth: HealthConfigured,
			wantFact:   FactKeyVaultAutoRenew,
			docsURL:    "https://learn.microsoft.com/en-us/azure/key-vault/certificates/configure-lifetime-rotation",
		},
		{
			name: "AutoRenew Self is automatic configured",
			keyVault: &KeyVault{
				Issuer:          "Self",
				LifetimeActions: []LifetimeAction{{Type: "AutoRenew"}},
			},
			wantMode:   ModeAutomatic,
			wantHealth: HealthConfigured,
			wantFact:   FactKeyVaultIssuer,
			docsURL:    "https://learn.microsoft.com/en-us/azure/key-vault/certificates/about-certificates",
		},
		{
			name:       "Self without actions is unknown",
			keyVault:   &KeyVault{Issuer: "Self"},
			wantMode:   ModeUnknown,
			wantHealth: HealthUnknown,
			wantFact:   FactKeyVaultNoActions,
			docsURL:    "https://learn.microsoft.com/en-us/azure/key-vault/certificates/about-certificates",
		},
		{
			name: "Unknown AutoRenew stays unknown",
			keyVault: &KeyVault{
				Issuer:          "Unknown",
				LifetimeActions: []LifetimeAction{{Type: "AutoRenew"}},
			},
			wantMode:   ModeUnknown,
			wantHealth: HealthUnknown,
			wantFact:   FactKeyVaultAutoRenew,
			docsURL:    "https://learn.microsoft.com/en-us/azure/key-vault/certificates/about-certificates",
		},
		{
			name: "EmailContacts only is manual positive evidence",
			keyVault: &KeyVault{
				Issuer:          "GlobalSign",
				ValidityMonths:  months(12),
				LifetimeActions: []LifetimeAction{{Type: "EmailContacts", DaysBeforeExpiry: days(30)}},
			},
			wantMode:   ModeManual,
			wantHealth: HealthUnknown,
			wantFact:   FactKeyVaultEmail,
			docsURL:    "https://learn.microsoft.com/en-us/azure/key-vault/certificates/tutorial-rotate-certificates",
		},
		{
			name: "Unknown issuer without actions is unknown",
			keyVault: &KeyVault{
				Issuer:          "Unknown",
				ValidityMonths:  months(12),
				LifetimeActions: []LifetimeAction{},
			},
			wantMode:   ModeUnknown,
			wantHealth: HealthUnknown,
			wantFact:   FactKeyVaultNoActions,
			docsURL:    "https://learn.microsoft.com/en-us/azure/key-vault/certificates/about-certificates",
		},
		{
			name: "validity above next limit is a risk",
			keyVault: &KeyVault{
				Issuer:          "DigiCert",
				ValidityMonths:  months(12),
				LifetimeActions: []LifetimeAction{{Type: "AutoRenew", DaysBeforeExpiry: days(30)}},
			},
			wantMode:   ModeAutomatic,
			wantHealth: HealthConfigured,
			wantRisk:   KindKeyVaultValidityExceedsNextLimit,
			docsURL:    "https://learn.microsoft.com/en-us/azure/key-vault/certificates/tutorial-rotate-certificates",
		},
		{
			name: "AutoRenew at lifetime is a risk",
			keyVault: &KeyVault{
				Issuer:          "DigiCert",
				ValidityMonths:  months(1),
				LifetimeActions: []LifetimeAction{{Type: "AutoRenew", LifetimePercentage: percentage(100)}},
			},
			wantMode:   ModeAutomatic,
			wantHealth: HealthConfigured,
			wantRisk:   KindKeyVaultRenewTriggerExceedsLifetime,
			docsURL:    "https://learn.microsoft.com/en-us/azure/key-vault/certificates/tutorial-rotate-certificates",
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if test.docsURL == "" {
				t.Fatal("test case must cite Microsoft Learn")
			}
			in := inputAt("2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z", "2026-02-01T00:00:00Z")
			in.KeyVault = test.keyVault
			got := Classify(in)
			if got.Mode != test.wantMode || got.Health != test.wantHealth {
				t.Fatalf("classification = %s/%s, want %s/%s", got.Mode, got.Health, test.wantMode, test.wantHealth)
			}
			if test.wantFact != "" {
				found := false
				for _, evidence := range got.Evidence {
					if evidence.Source == SourceKeyVault && evidence.Fact == test.wantFact {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("missing evidence fact %s: %+v", test.wantFact, got.Evidence)
				}
			}
			if test.wantRisk != "" {
				if _, ok := hasRisk(got, test.wantRisk); !ok {
					t.Fatalf("missing risk %s: %+v", test.wantRisk, got.Risks)
				}
			}
		})
	}
}

func TestKeyVaultValidityUsesPolicyAtEvaluationTime(t *testing.T) {
	months := 3
	base := Input{
		NotBefore: at("2026-01-01T00:00:00Z"),
		Policy: policy.Assessment{
			NextLimitDays:      100,
			NextLimitEffective: "2027-03-15T00:00:00Z",
		},
		KeyVault: &KeyVault{Issuer: "DigiCert", ValidityMonths: &months},
	}

	base.Now = at("2027-01-01T00:00:00Z")
	if _, ok := hasRisk(Classify(base), KindKeyVaultValidityExceedsNextLimit); ok {
		t.Fatal("three-month upper bound must fit the next 100-day limit")
	}
	months = 4
	risk, ok := hasRisk(Classify(base), KindKeyVaultValidityExceedsNextLimit)
	if !ok || !strings.Contains(risk.Detail, "100 days") {
		t.Fatalf("risk = %+v, want evaluation-time 100-day comparison", risk)
	}

	months = 3
	base.Now = at("2028-01-01T00:00:00Z")
	risk, ok = hasRisk(Classify(base), KindKeyVaultValidityExceedsNextLimit)
	if !ok || !strings.Contains(risk.Detail, "47 days") {
		t.Fatalf("risk = %+v, want evaluation-time 47-day comparison", risk)
	}
}

func TestKeyVaultMonthBounds(t *testing.T) {
	months := 1
	days := 29
	got := Classify(Input{
		Now: at("2026-01-01T00:00:00Z"),
		KeyVault: &KeyVault{
			Issuer:          "DigiCert",
			ValidityMonths:  &months,
			LifetimeActions: []LifetimeAction{{Type: "AutoRenew", DaysBeforeExpiry: &days}},
		},
	})
	if _, ok := hasRisk(got, KindKeyVaultRenewTriggerExceedsLifetime); !ok {
		t.Fatalf("29-day trigger must exceed the 28-day lower bound: %+v", got.Risks)
	}
}
