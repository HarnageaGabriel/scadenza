package inventory

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/HarnageaGabriel/scadenza/internal/azurekv"
	"github.com/HarnageaGabriel/scadenza/internal/ct"
	"github.com/HarnageaGabriel/scadenza/internal/kube"
	"github.com/HarnageaGabriel/scadenza/internal/owner"
	"github.com/HarnageaGabriel/scadenza/internal/renewal"
	"github.com/HarnageaGabriel/scadenza/internal/tlsprobe"
	"github.com/google/go-cmp/cmp"
)

func date(day int, month time.Month) time.Time {
	return time.Date(2026, month, day, 0, 0, 0, 0, time.UTC)
}

func TestCorrelateDiffCategories(t *testing.T) {
	now := date(1, time.February)
	tests := []struct {
		name        string
		ct          []ct.Certificate
		live        []tlsprobe.Result
		errs        []ProbeError
		unprobed    map[string]string
		domains     []string
		wantKinds   []string
		wantDetail  map[string]string
		wantFP      string
		wantPublic  *bool
		wantVerdict string
	}{
		{
			name:      "matched by fingerprint",
			domains:   []string{"example.com"},
			ct:        []ct.Certificate{{Fingerprint: "aa", SubjectNames: []string{"example.com", "www.example.com"}, Issuer: "CN=CA", NotBefore: date(1, time.January), NotAfter: date(2, time.April), Source: "certspotter", DedupKey: "1"}},
			live:      []tlsprobe.Result{{Host: "www.example.com", Port: 443, Fingerprint: "aa", Names: []string{"www.example.com"}, Issuer: "CN=CA", NotBefore: date(1, time.January), NotAfter: date(2, time.April), Trusted: true}},
			wantKinds: []string{KindMatched},
			wantFP:    "aa",
		},
		{
			name:      "ct only and live only",
			domains:   []string{"example.com"},
			ct:        []ct.Certificate{{Fingerprint: "bb", SubjectNames: []string{"shop.example.com"}, Issuer: "CN=CA", NotBefore: date(1, time.January), NotAfter: date(2, time.April), Source: "certspotter", DedupKey: "2"}},
			live:      []tlsprobe.Result{{Host: "shop.example.com", Port: 443, Fingerprint: "cc", Names: []string{"shop.example.com"}, Issuer: "CN=Other", NotBefore: date(1, time.January), NotAfter: date(2, time.April), Trusted: false}},
			wantKinds: []string{KindCTOnly, KindLiveOnly},
			wantDetail: map[string]string{
				KindLiveOnly: "private_or_untrusted",
				KindCTOnly:   "not presented",
			},
		},
		{
			name:      "not checked wildcard",
			domains:   []string{"example.com"},
			ct:        []ct.Certificate{{Fingerprint: "ww", SubjectNames: []string{"*.example.com"}, Issuer: "CN=CA", NotBefore: date(1, time.January), NotAfter: date(2, time.April), Source: "certspotter", DedupKey: "3"}},
			unprobed:  map[string]string{"*.example.com": "wildcard"},
			wantKinds: []string{KindNotChecked},
		},
		{
			name:      "not checked probe error",
			domains:   []string{"example.com"},
			ct:        []ct.Certificate{{Fingerprint: "ee", SubjectNames: []string{"api.example.com"}, Issuer: "CN=CA", NotBefore: date(1, time.January), NotAfter: date(2, time.April), Source: "certspotter", DedupKey: "4"}},
			errs:      []ProbeError{{Host: "api.example.com", Port: 443, Class: "refused"}},
			wantKinds: []string{KindNotChecked},
		},
		{
			name:      "expired CT-only dropped",
			domains:   []string{"example.com"},
			ct:        []ct.Certificate{{Fingerprint: "ex", SubjectNames: []string{"old.example.com"}, Issuer: "CN=CA", NotBefore: date(1, time.January), NotAfter: date(15, time.January), Source: "certspotter", DedupKey: "5"}},
			wantKinds: []string{},
		},
		{
			name:      "san of another host is not observed",
			domains:   []string{"example.com"},
			ct:        []ct.Certificate{{Fingerprint: "dd", SubjectNames: []string{"www.example.com"}, Issuer: "CN=CA", NotBefore: date(1, time.January), NotAfter: date(2, time.April), Source: "certspotter", DedupKey: "11"}},
			live:      []tlsprobe.Result{{Host: "example.com", Port: 443, Fingerprint: "ee", Names: []string{"example.com", "www.example.com"}, Issuer: "CN=Other", NotBefore: date(1, time.January), NotAfter: date(2, time.April), Trusted: true}},
			wantKinds: []string{KindLiveOnly, KindNotChecked},
		},
		{
			name:      "unknown without fingerprint or serial",
			domains:   []string{"example.com"},
			ct:        []ct.Certificate{{SubjectNames: []string{"x.example.com"}, Issuer: "CN=CA", NotBefore: date(1, time.January), NotAfter: date(2, time.April), Source: "crtsh", DedupKey: "6"}},
			wantKinds: []string{KindUnknown},
		},
		{
			// An expired CT-only record is dropped even when it lacks a
			// fingerprint and serial. See docs/cli/scan.md.
			name:      "expired CT-only dropped without fingerprint or serial",
			domains:   []string{"example.com"},
			ct:        []ct.Certificate{{SubjectNames: []string{"old.example.com"}, Issuer: "CN=CA", NotBefore: date(1, time.January), NotAfter: date(5, time.January), Source: "crtsh", DedupKey: "12"}},
			wantKinds: []string{},
		},
		{
			name:    "crtsh correlates by issuer and serial",
			domains: []string{"example.com"},
			ct: []ct.Certificate{{
				SubjectNames: []string{"x.example.com"}, Issuer: "CN=Example CA, O=Org", Serial: "ABC",
				NotBefore: date(1, time.January), NotAfter: date(2, time.April), Source: "crtsh", DedupKey: "10:ABC",
			}},
			live: []tlsprobe.Result{{
				Host: "x.example.com", Port: 443, Fingerprint: "ff", Serial: "0abc", Names: []string{"x.example.com"},
				Issuer: "O=Org, CN=Example CA", NotBefore: date(1, time.January), NotAfter: date(2, time.April), Trusted: true,
			}},
			wantKinds: []string{KindMatched},
			wantFP:    "ff",
		},
		{
			name:        "exceeds 100 days",
			domains:     []string{"example.com"},
			ct:          []ct.Certificate{{Fingerprint: "gg", SubjectNames: []string{"long.example.com"}, Issuer: "CN=CA", NotBefore: date(1, time.January), NotAfter: date(20, time.July), Source: "certspotter", DedupKey: "7"}},
			live:        []tlsprobe.Result{{Host: "long.example.com", Port: 443, Fingerprint: "gg", Names: []string{"long.example.com"}, Issuer: "CN=CA", NotBefore: date(1, time.January), NotAfter: date(20, time.July), Trusted: true}},
			wantKinds:   []string{KindExceeds100D, KindMatched},
			wantVerdict: "exceeds",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := Input{Domains: test.domains, CT: test.ct, Live: test.live, Errors: test.errs, Unprobed: test.unprobed, Now: now}
			certificates, findings := Correlate(input)
			again, againFindings := Correlate(input)
			if diff := cmp.Diff(certificates, again); diff != "" {
				t.Fatalf("non-deterministic certificates (-first +second):\n%s", diff)
			}
			if diff := cmp.Diff(findings, againFindings); diff != "" {
				t.Fatalf("non-deterministic findings (-first +second):\n%s", diff)
			}
			kinds := make([]string, 0, len(findings))
			for _, finding := range findings {
				kinds = append(kinds, finding.Kind)
			}
			slices.Sort(kinds)
			want := slices.Clone(test.wantKinds)
			slices.Sort(want)
			if diff := cmp.Diff(want, kinds); diff != "" {
				t.Fatalf("finding kinds mismatch (-want +got):\n%s", diff)
			}
			for _, finding := range findings {
				if substring, ok := test.wantDetail[finding.Kind]; ok && !strings.Contains(finding.Detail, substring) {
					t.Errorf("%s detail %q missing %q", finding.Kind, finding.Detail, substring)
				}
			}
			if test.wantFP != "" {
				found := false
				for _, certificate := range certificates {
					if certificate.Fingerprint == test.wantFP {
						found = true
					}
				}
				if !found {
					t.Fatalf("fingerprint %q absent from %v", test.wantFP, certificates)
				}
			}
			if test.wantVerdict != "" {
				matched := false
				for _, certificate := range certificates {
					if certificate.Verdict100D == test.wantVerdict {
						matched = true
					}
				}
				if !matched {
					t.Fatalf("verdict %q absent from %v", test.wantVerdict, certificates)
				}
			}
		})
	}
}

func TestExpiredCTOnlyDroppedButKeptAsHistory(t *testing.T) {
	now := date(1, time.June)
	expired := ct.Certificate{Fingerprint: "old", SubjectNames: []string{"example.com"}, Issuer: "CN=CA", NotBefore: date(1, time.January), NotAfter: date(1, time.March), Source: "crtsh", DedupKey: "old"}

	t.Run("expired CT-only is not listed", func(t *testing.T) {
		certificates, findings := Correlate(Input{Domains: []string{"example.com"}, CT: []ct.Certificate{expired}, Now: now})
		if len(certificates) != 0 || len(findings) != 0 {
			t.Fatalf("certificates = %+v, findings = %+v, want both empty", certificates, findings)
		}
	})

	t.Run("expired live-observed is kept", func(t *testing.T) {
		live := tlsprobe.Result{Host: "example.com", Port: 443, Fingerprint: "old", Names: []string{"example.com"}, Issuer: "CN=CA", NotBefore: date(1, time.January), NotAfter: date(1, time.March), Trusted: true}
		certificates, findings := Correlate(Input{Domains: []string{"example.com"}, CT: []ct.Certificate{expired}, Live: []tlsprobe.Result{live}, Now: now})
		if len(certificates) != 1 || certificates[0].Fingerprint != "old" {
			t.Fatalf("certificates = %+v, want the expired live certificate kept", certificates)
		}
		if len(findings) != 1 || findings[0].Kind != KindMatched {
			t.Fatalf("findings = %+v, want one matched", findings)
		}
	})

	t.Run("expired kube-observed is kept", func(t *testing.T) {
		secret := kube.Certificate{Fingerprint: "old", DedupKey: "ns/secret", Names: []string{"example.com"}, NotBefore: date(1, time.January), NotAfter: date(1, time.March)}
		certificates, findings := Correlate(Input{Domains: []string{"example.com"}, CT: []ct.Certificate{expired}, Kube: []kube.Certificate{secret}, Now: now})
		if len(certificates) != 1 || certificates[0].Fingerprint != "old" {
			t.Fatalf("certificates = %+v, want the expired Kubernetes certificate kept", certificates)
		}
		if len(findings) != 1 || findings[0].Kind != KindNotChecked {
			t.Fatalf("findings = %+v, want one not_checked", findings)
		}
	})

	t.Run("expired Key Vault-observed is kept", func(t *testing.T) {
		vault := azurekv.Certificate{Fingerprint: "old", Names: []string{"example.com"}, NotBefore: date(1, time.January), NotAfter: date(1, time.March), Facts: azurekv.Facts{Vault: "v", Name: "n", Version: "1"}}
		certificates, findings := Correlate(Input{Domains: []string{"example.com"}, CT: []ct.Certificate{expired}, Azure: []azurekv.Certificate{vault}, Now: now})
		if len(certificates) != 1 || certificates[0].Fingerprint != "old" {
			t.Fatalf("certificates = %+v, want the expired Key Vault certificate kept", certificates)
		}
		if len(findings) != 1 || findings[0].Kind != KindNotChecked {
			t.Fatalf("findings = %+v, want one not_checked", findings)
		}
	})

	t.Run("expired CT history still classifies the current certificate", func(t *testing.T) {
		historyOne := ct.Certificate{Fingerprint: "h1", SubjectNames: []string{"example.com"}, Issuer: "CN=CA", NotBefore: date(22, time.January), NotAfter: date(23, time.March), Source: "crtsh", DedupKey: "h1"}
		historyTwo := ct.Certificate{Fingerprint: "h2", SubjectNames: []string{"example.com"}, Issuer: "CN=CA", NotBefore: date(23, time.March), NotAfter: date(22, time.May), Source: "crtsh", DedupKey: "h2"}
		current := ct.Certificate{Fingerprint: "cur", SubjectNames: []string{"example.com"}, Issuer: "CN=CA", NotBefore: date(22, time.May), NotAfter: date(20, time.August), Source: "crtsh", DedupKey: "cur"}
		live := tlsprobe.Result{Host: "example.com", Port: 443, Fingerprint: "cur", Names: []string{"example.com"}, Issuer: "CN=CA", NotBefore: date(22, time.May), NotAfter: date(20, time.August), Trusted: true}
		certificates, findings := Correlate(Input{Domains: []string{"example.com"}, CT: []ct.Certificate{historyOne, historyTwo, current}, Live: []tlsprobe.Result{live}, Now: now})
		if len(certificates) != 1 || certificates[0].Fingerprint != "cur" {
			t.Fatalf("certificates = %+v, want only the current certificate", certificates)
		}
		if certificates[0].Renewal.Mode != renewal.ModeAutomatic {
			t.Fatalf("renewal = %+v, want automatic inferred from the expired CT history", certificates[0].Renewal)
		}
		if len(findings) != 1 || findings[0].Kind != KindMatched {
			t.Fatalf("findings = %+v, want one matched", findings)
		}
	})
}

func TestCorrelateKubeNamesAndExpiry(t *testing.T) {
	names := []string{"api.example.com", "www.example.com"}
	notAfter := date(2, time.April)
	kubeRecord := kube.Certificate{
		DedupKey: "cert-manager/payments/api",
		Names:    names,
		NotAfter: notAfter,
		Observations: []kube.Observation{{
			Source:   kube.SourceCertManager,
			Location: "payments/api",
		}},
	}
	ctOne := ct.Certificate{
		SubjectNames: names,
		NotAfter:     notAfter,
		Source:       "certspotter",
		DedupKey:     "one",
	}
	ctTwo := ct.Certificate{
		SubjectNames: names,
		NotAfter:     notAfter,
		Source:       "crtsh",
		DedupKey:     "two",
	}

	t.Run("exactly one CT match joins", func(t *testing.T) {
		certificates, _ := Correlate(Input{CT: []ct.Certificate{ctOne}, Kube: []kube.Certificate{kubeRecord}, Now: date(1, time.February)})
		if len(certificates) != 1 {
			t.Fatalf("certificates = %+v", certificates)
		}
		if certificates[0].CorrelationMethod != CorrelationNamesExpiry {
			t.Fatalf("correlation_method = %q, want %q", certificates[0].CorrelationMethod, CorrelationNamesExpiry)
		}
		if len(certificates[0].Observations) != 2 {
			t.Fatalf("observations = %+v", certificates[0].Observations)
		}
	})

	t.Run("ambiguous CT matches stay separate", func(t *testing.T) {
		certificates, _ := Correlate(Input{CT: []ct.Certificate{ctOne, ctTwo}, Kube: []kube.Certificate{kubeRecord}, Now: date(1, time.February)})
		if len(certificates) != 3 {
			t.Fatalf("certificates = %+v", certificates)
		}
		for _, certificate := range certificates {
			if certificate.CorrelationMethod == CorrelationNamesExpiry {
				t.Fatalf("ambiguous record was weakly joined: %+v", certificate)
			}
		}
	})

	t.Run("different expiry stays separate", func(t *testing.T) {
		other := kubeRecord
		other.NotAfter = date(3, time.April)
		certificates, _ := Correlate(Input{CT: []ct.Certificate{ctOne}, Kube: []kube.Certificate{other}, Now: date(1, time.February)})
		if len(certificates) != 2 {
			t.Fatalf("certificates = %+v", certificates)
		}
	})
}

func TestCorrelateIPSANCertificateFromKubeAndLive(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "cn-ignored.example.com"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    date(1, time.January),
		NotAfter:     date(2, time.April),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsListener := tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			connection, acceptErr := tlsListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				if tlsConn, ok := conn.(*tls.Conn); ok {
					_ = tlsConn.Handshake()
				}
			}(connection)
		}
	}()
	t.Cleanup(func() {
		_ = tlsListener.Close()
		<-done
	})
	port := listener.Addr().(*net.TCPAddr).Port
	result, err := (&tlsprobe.Prober{Timeout: 2 * time.Second}).Probe(context.Background(), "127.0.0.1", port, "")
	if err != nil {
		t.Fatal(err)
	}
	kubeNames := kube.Names(leaf)
	if !slices.Equal(kubeNames, []string{"127.0.0.1"}) || !slices.Equal(result.Names, kubeNames) {
		t.Fatalf("kube names = %v, live names = %v, want the IP SAN only", kubeNames, result.Names)
	}
	certificates, findings := Correlate(Input{
		Kube: []kube.Certificate{{
			DedupKey:  "secret/ip/tls",
			Names:     kubeNames,
			NotBefore: leaf.NotBefore,
			NotAfter:  leaf.NotAfter,
			Observations: []kube.Observation{{
				Source:   kube.SourceSecret,
				Location: "default/ip-tls",
			}},
		}},
		Live: []tlsprobe.Result{result},
		Now:  date(1, time.February),
	})
	if len(certificates) != 1 {
		t.Fatalf("certificates = %+v, want one correlated certificate", certificates)
	}
	if certificates[0].CorrelationMethod != CorrelationNamesExpiry {
		t.Fatalf("correlation_method = %q, want %q", certificates[0].CorrelationMethod, CorrelationNamesExpiry)
	}
	if len(certificates[0].Observations) != 2 {
		t.Fatalf("observations = %+v, want the live and Kubernetes observations merged", certificates[0].Observations)
	}
	for _, finding := range findings {
		if finding.Kind == KindKubeOnly {
			t.Fatalf("the same certificate was split across sources: %+v", findings)
		}
	}
}

func TestCorrelatePublicAndLifetime(t *testing.T) {
	now := date(1, time.February)
	certificates, _ := Correlate(Input{
		Domains: []string{"example.com"},
		CT:      []ct.Certificate{{Fingerprint: "aa", SubjectNames: []string{"example.com"}, Issuer: "CN=CA", NotBefore: date(1, time.January), NotAfter: date(1, time.April), Source: "certspotter", DedupKey: "1"}},
		Live:    []tlsprobe.Result{{Host: "example.com", Port: 443, Fingerprint: "aa", Names: []string{"example.com"}, Issuer: "CN=CA", NotBefore: date(1, time.January), NotAfter: date(1, time.April), Trusted: true}},
		Now:     now,
	})
	if len(certificates) != 1 {
		t.Fatalf("certificates = %v", certificates)
	}
	certificate := certificates[0]
	if certificate.Public == nil || !*certificate.Public {
		t.Fatalf("public = %v", certificate.Public)
	}
	if certificate.LifetimeDays != 90 || certificate.Verdict100D != "ok" {
		t.Fatalf("lifetime = %d/%s", certificate.LifetimeDays, certificate.Verdict100D)
	}
	if len(certificate.Observations) != 2 {
		t.Fatalf("observations = %v", certificate.Observations)
	}

	ctOnly, _ := Correlate(Input{
		Domains: []string{"example.com"},
		CT:      []ct.Certificate{{Fingerprint: "zz", SubjectNames: []string{"other.example.com"}, Issuer: "CN=CA", NotBefore: date(1, time.January), NotAfter: date(1, time.April), Source: "crtsh", DedupKey: "9"}},
		Now:     now,
	})
	if len(ctOnly) != 1 || ctOnly[0].Public != nil {
		t.Fatalf("CT-only public = %v", ctOnly)
	}
}

func TestCorrelateAggregatesTrustAcrossObservations(t *testing.T) {
	now := date(1, time.February)
	long := ct.Certificate{Fingerprint: "aa", SubjectNames: []string{"example.com"}, Issuer: "CN=CA", NotBefore: date(1, time.January), NotAfter: date(20, time.July), Source: "certspotter", DedupKey: "1"}
	unknown := kube.Certificate{Fingerprint: "aa", Names: []string{"example.com"}, NotBefore: long.NotBefore, NotAfter: long.NotAfter}
	certificates, findings := Correlate(Input{CT: []ct.Certificate{long}, Kube: []kube.Certificate{unknown}, Now: now})
	if certificates[0].Verdict100D != "exceeds" {
		t.Fatalf("CT+kube verdict = %q", certificates[0].Verdict100D)
	}
	foundExceeds := false
	for _, finding := range findings {
		foundExceeds = foundExceeds || finding.Kind == KindExceeds100D
	}
	if !foundExceeds {
		t.Fatalf("findings = %+v", findings)
	}

	certificates, _ = Correlate(Input{Live: []tlsprobe.Result{
		{Host: "a.example.com", Port: 443, Fingerprint: "bb", Trusted: false},
		{Host: "b.example.com", Port: 443, Fingerprint: "bb", Trusted: true},
	}, Now: now})
	if certificates[0].Public == nil || !*certificates[0].Public {
		t.Fatalf("mixed trust public = %v", certificates[0].Public)
	}
}

func TestNormalization(t *testing.T) {
	issuerPairs := [][2]string{
		{"CN=Example CA, O=Org", "O=Org,CN=Example CA"},
		{"/C=US/O=Org/CN=Example", "CN=Example, O=Org, C=US"},
		{`C=US, O="DigiCert, Inc.", CN=CA`, `C=US,O=DigiCert\, Inc.,CN=CA`},
		{`C=US, O="DigiCert, Inc.", CN=CA`, `CN=CA,O=DigiCert\, Inc.,C=US`},
	}
	for _, pair := range issuerPairs {
		if normalizeIssuer(pair[0]) != normalizeIssuer(pair[1]) {
			t.Errorf("normalizeIssuer(%q) = %q, normalizeIssuer(%q) = %q", pair[0], normalizeIssuer(pair[0]), pair[1], normalizeIssuer(pair[1]))
		}
	}
	if normalizeIssuer(`CN="a,O=b"`) == normalizeIssuer("CN=a, O=b") {
		t.Fatalf("different issuers normalized to the same key")
	}
	for _, serial := range []string{"00AB", "0xab", "AB", "abc"} {
		if normalizeSerial(serial) != "ab" && normalizeSerial(serial) != "abc" {
			t.Errorf("normalizeSerial(%q) = %q", serial, normalizeSerial(serial))
		}
	}
	if normalizeSerial("0abc") != "abc" {
		t.Fatalf("normalizeSerial(0abc) = %q", normalizeSerial("0abc"))
	}
	scopes := []struct {
		name   string
		domain []string
		want   bool
	}{
		{"example.com", []string{"example.com"}, true},
		{"www.example.com", []string{"example.com"}, true},
		{"*.example.com", []string{"example.com"}, true},
		{"other.com", []string{"example.com"}, false},
		{"notexample.com", []string{"example.com"}, false},
	}
	for _, scope := range scopes {
		if got := inScope(scope.name, scope.domain); got != scope.want {
			t.Errorf("inScope(%q) = %v, want %v", scope.name, got, scope.want)
		}
	}
}

func kubeFacts(namespace, name string) *kube.Kubernetes {
	return &kube.Kubernetes{Resource: "kubernetes.io/tls", Namespace: namespace, Name: name}
}

func TestCorrelateKubernetesOnly(t *testing.T) {
	now := date(1, time.February)
	input := Input{
		Now: now,
		Kube: []kube.Certificate{{
			Fingerprint: "ee",
			DedupKey:    "secret/payments/db",
			Serial:      "0a",
			Names:       []string{"db.payments.svc"},
			Issuer:      "CN=Kube CA",
			NotBefore:   date(1, time.January),
			NotAfter:    date(1, time.April),
			Owners:      []owner.Owner{{Value: "team-pay", Source: owner.SourceLabel, Location: "secret/payments/db"}},
			Observations: []kube.Observation{{
				Source:     kube.SourceSecret,
				Location:   "payments/db",
				Detail:     "kubernetes.io/tls secret",
				Kubernetes: kubeFacts("payments", "db"),
			}},
		}},
	}
	certificates, findings := Correlate(input)
	again, againFindings := Correlate(input)
	if diff := cmp.Diff(certificates, again); diff != "" {
		t.Fatalf("non-deterministic certificates (-first +second):\n%s", diff)
	}
	if diff := cmp.Diff(findings, againFindings); diff != "" {
		t.Fatalf("non-deterministic findings (-first +second):\n%s", diff)
	}
	if len(certificates) != 1 {
		t.Fatalf("certificates = %+v", certificates)
	}
	certificate := certificates[0]
	if certificate.LifetimeDays != 90 {
		t.Fatalf("lifetime = %d", certificate.LifetimeDays)
	}
	if certificate.Verdict100D != VerdictNotApplicable {
		t.Fatalf("verdict = %q, want %q", certificate.Verdict100D, VerdictNotApplicable)
	}
	if certificate.Public != nil {
		t.Fatalf("public = %v, want unknown", *certificate.Public)
	}
	if len(certificate.Owners) != 1 || certificate.Owners[0].Source != owner.SourceLabel {
		t.Fatalf("owners = %+v", certificate.Owners)
	}
	if certificate.Observations[0].Kubernetes == nil {
		t.Fatalf("kubernetes facts missing: %+v", certificate.Observations)
	}
	if len(findings) != 1 || findings[0].Kind != KindKubeOnly {
		t.Fatalf("findings = %+v", findings)
	}
}

func TestCorrelateKubernetesPublicVerdict(t *testing.T) {
	public := true
	certificates, findings := Correlate(Input{
		Now: date(1, time.February),
		Kube: []kube.Certificate{{
			Fingerprint: "ff",
			DedupKey:    "secret/payments/public",
			Names:       []string{"public.example.com"},
			NotBefore:   date(1, time.January),
			NotAfter:    date(1, time.April),
			Public:      &public,
			Observations: []kube.Observation{{
				Source:     kube.SourceSecret,
				Location:   "payments/public",
				Detail:     "kubernetes.io/tls secret",
				Kubernetes: kubeFacts("payments", "public"),
			}},
		}},
	})
	if len(certificates) != 1 || certificates[0].Verdict100D != "ok" {
		t.Fatalf("certificates = %+v", certificates)
	}
	if certificates[0].Public == nil || !*certificates[0].Public {
		t.Fatalf("public = %+v", certificates[0].Public)
	}
	if len(findings) != 1 || findings[0].Kind != KindKubeOnly {
		t.Fatalf("findings = %+v", findings)
	}
}

func TestCorrelateKubernetesCorrelatesWithCTAndLive(t *testing.T) {
	live := tlsprobe.Result{
		Host: "www.example.com", Port: 443, Fingerprint: "aa", Names: []string{"www.example.com"},
		Issuer: "CN=CA", NotBefore: date(1, time.January), NotAfter: date(1, time.April), Trusted: true,
	}
	certificates, findings := Correlate(Input{
		Domains: []string{"example.com"},
		Now:     date(1, time.February),
		CT: []ct.Certificate{{
			Fingerprint: "aa", SubjectNames: []string{"example.com", "www.example.com"}, Issuer: "CN=CA",
			NotBefore: date(1, time.January), NotAfter: date(1, time.April), Source: "certspotter", DedupKey: "1",
		}},
		Live: []tlsprobe.Result{live},
		Kube: []kube.Certificate{{
			Fingerprint: "aa",
			DedupKey:    "secret/web/tls",
			Names:       []string{"example.com"},
			NotBefore:   date(1, time.January),
			NotAfter:    date(1, time.April),
			Owners:      []owner.Owner{{Value: "team-web", Source: owner.SourceMappingFile, Location: "domain/example.com"}},
			Observations: []kube.Observation{{
				Source:     kube.SourceSecret,
				Location:   "web/tls",
				Detail:     "kubernetes.io/tls secret",
				Kubernetes: kubeFacts("web", "tls"),
			}},
		}},
	})
	if len(certificates) != 1 {
		t.Fatalf("certificates = %+v", certificates)
	}
	certificate := certificates[0]
	if len(certificate.Observations) != 3 {
		t.Fatalf("observations = %+v", certificate.Observations)
	}
	if len(certificate.Owners) != 1 || certificate.Owners[0].Value != "team-web" {
		t.Fatalf("owners = %+v", certificate.Owners)
	}
	if certificate.Verdict100D != "ok" || certificate.Public == nil || !*certificate.Public {
		t.Fatalf("verdict=%q public=%v", certificate.Verdict100D, certificate.Public)
	}
	if len(findings) != 1 || findings[0].Kind != KindMatched {
		t.Fatalf("findings = %+v", findings)
	}
}

func TestCorrelateMetadataOnlySecretIsReported(t *testing.T) {
	certificates, findings := Correlate(Input{
		Kube: []kube.Certificate{{
			DedupKey: "secret-metadata/payments/db-tls",
			Observations: []kube.Observation{{
				Source:   kube.SourceSecretMetadata,
				Location: "payments/db-tls",
				Detail:   "kubernetes.io/tls Secret metadata; certificate data not read",
			}},
			Owners: []owner.Owner{{Value: "team-pay", Source: owner.SourceLabel, Location: "payments/db-tls"}},
		}},
		Now: date(1, time.February),
	})
	if len(certificates) != 1 {
		t.Fatalf("certificates = %+v", certificates)
	}
	certificate := certificates[0]
	if certificate.CorrelationMethod != CorrelationUnresolved {
		t.Fatalf("correlation_method = %q, want %q", certificate.CorrelationMethod, CorrelationUnresolved)
	}
	if len(certificate.Observations) != 1 || certificate.Observations[0].Source != kube.SourceSecretMetadata {
		t.Fatalf("observations = %+v", certificate.Observations)
	}
	if len(certificate.Owners) != 1 || certificate.Owners[0].Value != "team-pay" {
		t.Fatalf("owners = %+v", certificate.Owners)
	}
	if len(findings) != 1 || findings[0].Kind != KindKubeOnly {
		t.Fatalf("findings = %+v", findings)
	}
}

func TestNormalizeIssuerMultiValuedRDN(t *testing.T) {
	if normalizeIssuer("OU=a+CN=b,C=US") != normalizeIssuer("C=US, OU = a + CN = b") {
		t.Fatal("multi-valued RDN spellings differ")
	}
}
