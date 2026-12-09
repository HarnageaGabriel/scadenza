package tlsprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/HarnageaGabriel/scadenza/internal/clock"
)

// failingDialer fails every dial with a fixed error, so a test can decide
// which failure the probe has to classify.
type failingDialer struct {
	err error
}

func (d *failingDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, d.err
}

// TestSpecialAddressReasonUnwrapsTheIPv4CompatibleForm proves the guard
// unwraps the IPv4-compatible IPv6 form (::a.b.c.d) and applies the rules of
// the IPv4 address it carries, so the compatible form of a loopback, a
// link-local and a cloud metadata address is refused with the reason of the
// address it carries and is never dialed (docs/network.md, "TLS probes in
// detail": the guard refuses the IPv4-compatible form of every address it
// refuses).
func TestSpecialAddressReasonUnwrapsTheIPv4CompatibleForm(t *testing.T) {
	tests := []struct {
		name    string
		address string
		reason  string
	}{
		{name: "loopback", address: "::127.0.0.1", reason: "a loopback address"},
		{name: "link local", address: "::169.254.169.254", reason: "a link-local unicast address"},
		{name: "cloud metadata", address: "::100.100.100.200", reason: "a cloud metadata address"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ip := net.ParseIP(test.address)
			if ip == nil {
				t.Fatalf("test address %q does not parse", test.address)
			}
			reason := specialAddressReason(ip)
			if reason != test.reason {
				t.Fatalf("specialAddressReason(%q) = %q, want %q", test.address, reason, test.reason)
			}
		})
	}
}

// TestFilterSpecialAddressesNamesTheZoneAndUnparseableReasons proves the
// guard strips the zone suffix before it parses an address, so a zoned
// link-local address is refused with the reason of the address the zone names
// and not with the unparseable reason, and an address that does not parse at
// all is refused with the unparseable reason (the guard fails closed).
func TestFilterSpecialAddressesNamesTheZoneAndUnparseableReasons(t *testing.T) {
	allowed, blocked := filterSpecialAddresses([]string{"fe80::1%eth0"})
	if len(allowed) != 0 {
		t.Fatalf("allowed = %v, want the zoned link-local address to be refused", allowed)
	}
	if blocked.Address != "fe80::1%eth0" {
		t.Fatalf("blocked address = %q, want the address as it was resolved", blocked.Address)
	}
	if blocked.Reason != "a link-local unicast address" {
		t.Fatalf("blocked reason = %q, want the reason of the address the zone names", blocked.Reason)
	}

	allowed, blocked = filterSpecialAddresses([]string{"not-an-ip"})
	if len(allowed) != 0 {
		t.Fatalf("allowed = %v, want the unparseable address to be refused", allowed)
	}
	if blocked.Address != "not-an-ip" || blocked.Reason != "an unparseable address" {
		t.Fatalf("blocked = %+v, want the unparseable address and its reason", blocked)
	}
}

// TestProbeAcceptsEveryPortInRange proves a port outside the range 1 to 65535
// is refused before anything is dialed, and a port inside the range is dialed:
// the highest port of the range is a port the probe may dial, so it is never
// refused as out of range (the port of a target is between 1 and 65535, as
// the configuration and the command line require).
func TestProbeAcceptsEveryPortInRange(t *testing.T) {
	tests := []struct {
		name           string
		port           int
		wantOutOfRange bool
	}{
		{name: "zero", port: 0, wantOutOfRange: true},
		{name: "highest", port: 65535},
		{name: "above the highest", port: 65536, wantOutOfRange: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dialer := &recordingDialer{}
			prober := &Prober{Clock: clock.Fixed{Time: testNow}, Timeout: 2 * time.Second, Dialer: dialer}
			_, err := prober.Probe(context.Background(), "127.0.0.1", test.port, "")
			dialed := dialer.dialedAddresses()
			if test.wantOutOfRange {
				if err == nil {
					t.Fatalf("probe of port %d succeeded, want the port to be refused", test.port)
				}
				if len(dialed) != 0 {
					t.Fatalf("probe dialed %v, want nothing to be dialed for a port out of range", dialed)
				}
				if !saysPortOutOfRange(err) {
					t.Fatalf("probe of port %d error = %v, want the port out of range error", test.port, err)
				}
				return
			}
			if saysPortOutOfRange(err) {
				t.Fatalf("probe of port %d was refused as out of range", test.port)
			}
			want := fmt.Sprintf("127.0.0.1:%d", test.port)
			if len(dialed) != 1 || dialed[0] != want {
				t.Fatalf("dialed = %v, want the port %d to be dialed", dialed, test.port)
			}
		})
	}
}

// saysPortOutOfRange reports whether err is the probe refusing a port that is
// outside the range 1 to 65535.
func saysPortOutOfRange(err error) bool {
	var probeErr *Error
	if !errors.As(err, &probeErr) {
		return false
	}
	if probeErr.Err == nil {
		return false
	}
	return strings.Contains(probeErr.Err.Error(), "out of range")
}

// TestProbeSendsNoServerNameForAnIPLiteral proves the probe reports no SNI
// for an IP literal and the host name as the SNI for a name, so the recorded
// server name is the name that was probed and an IP literal is never recorded
// as a server name (the probe verifies the chain against the IP literal when
// no name is known).
func TestProbeSendsNoServerNameForAnIPLiteral(t *testing.T) {
	_, _, leaf := signedCertificate(t, leafTemplate([]string{"sni.test"}, 90*24*time.Hour), nil, nil)
	host, port := serve(t, &tls.Config{Certificates: []tls.Certificate{leaf}})

	literal, err := (&Prober{Clock: clock.Fixed{Time: testNow}, Timeout: 5 * time.Second}).Probe(context.Background(), host, port, "")
	if err != nil {
		t.Fatalf("probe of the IP literal failed: %v", err)
	}
	if literal.SNI != "" {
		t.Fatalf("SNI = %q, want no server name for an IP literal", literal.SNI)
	}

	named, err := (&Prober{
		Clock:    clock.Fixed{Time: testNow},
		Timeout:  5 * time.Second,
		Resolver: &stubResolver{addresses: []string{host}},
		Dialer:   &recordingDialer{target: fmt.Sprintf("%s:%d", host, port)},
	}).Probe(context.Background(), "named.test", port, "")
	if err != nil {
		t.Fatalf("probe of the name failed: %v", err)
	}
	if named.SNI != "named.test" {
		t.Fatalf("SNI = %q, want the probed host name", named.SNI)
	}
}

// TestProbeRecordsWhetherTheChainHasAnIntermediate proves the probe records
// whether the server presented more than the leaf: a server that presents
// only the leaf reports no intermediate and a server that presents a leaf and
// an intermediate reports one (ADR 0004: the hook records "whether the chain
// contained more than the leaf").
func TestProbeRecordsWhetherTheChainHasAnIntermediate(t *testing.T) {
	ca, caKey := authority(t)
	_, _, leafOnly := signedCertificate(t, leafTemplate([]string{"chain.test"}, 90*24*time.Hour), nil, nil)
	leafOnlyHost, leafOnlyPort := serve(t, &tls.Config{Certificates: []tls.Certificate{leafOnly}})

	_, _, withIntermediate := signedCertificate(t, leafTemplate([]string{"chain.test"}, 90*24*time.Hour), ca, caKey)
	withIntermediate.Certificate = append(withIntermediate.Certificate, ca.Raw)
	chainHost, chainPort := serve(t, &tls.Config{Certificates: []tls.Certificate{withIntermediate}})

	prober := &Prober{Clock: clock.Fixed{Time: testNow}, Timeout: 5 * time.Second}
	result, err := prober.Probe(context.Background(), leafOnlyHost, leafOnlyPort, "chain.test")
	if err != nil {
		t.Fatalf("probe of the server that presented only the leaf failed: %v", err)
	}
	if result.ChainHasIntermediate {
		t.Fatal("a server that presented only the leaf reported an intermediate")
	}

	result, err = prober.Probe(context.Background(), chainHost, chainPort, "chain.test")
	if err != nil {
		t.Fatalf("probe of the server that presented an intermediate failed: %v", err)
	}
	if !result.ChainHasIntermediate {
		t.Fatal("a server that presented a leaf and an intermediate reported no intermediate")
	}
}

// TestClassifyDialNamesTheDialFailure proves a dial failure is classified by
// its cause: a name that cannot be resolved is dns, a deadline is
// connect-timeout, a refused connection is refused and a cancelled probe is
// canceled (ADR 0004: every failure class is recorded).
func TestClassifyDialNamesTheDialFailure(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, cancelExpired := context.WithDeadline(context.Background(), time.Unix(1, 0))
	defer cancelExpired()

	tests := []struct {
		name string
		ctx  context.Context
		err  error
		want ErrorClass
	}{
		{
			name: "no such host",
			ctx:  context.Background(),
			err:  &net.DNSError{Err: "no such host", Name: "missing.test", IsNotFound: true},
			want: ClassDNS,
		},
		{
			name: "deadline",
			ctx:  context.Background(),
			err:  context.DeadlineExceeded,
			want: ClassConnectTimeout,
		},
		{
			name: "deadline reached",
			ctx:  expired,
			err:  errors.New("dial tcp 127.0.0.1:443: i/o timeout"),
			want: ClassConnectTimeout,
		},
		{
			name: "refused",
			ctx:  context.Background(),
			err:  fmt.Errorf("dial tcp 127.0.0.1:443: %w", refusedErrno),
			want: ClassRefused,
		},
		{
			name: "canceled",
			ctx:  context.Background(),
			err:  context.Canceled,
			want: ClassCanceled,
		},
		{
			name: "canceled probe",
			ctx:  canceled,
			err:  errors.New("dial tcp 127.0.0.1:443: operation was canceled"),
			want: ClassCanceled,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := classifyDial(test.ctx, test.err); got != test.want {
				t.Fatalf("classifyDial(%v) = %v, want %v", test.err, got, test.want)
			}
		})
	}
}

// TestProbeReportsADialFailureAsDNS proves a dial failure that carries a DNS
// error is reported with the dns class, so a name that cannot be resolved is
// not recorded as a plain handshake failure.
func TestProbeReportsADialFailureAsDNS(t *testing.T) {
	prober := &Prober{
		Clock:   clock.Fixed{Time: testNow},
		Timeout: 2 * time.Second,
		Dialer:  &failingDialer{err: &net.DNSError{Err: "no such host", Name: "missing.test", IsNotFound: true}},
	}
	_, err := prober.Probe(context.Background(), "127.0.0.1", 443, "")
	if class(err) != ClassDNS {
		t.Fatalf("dial failure class = %v (err=%v)", class(err), err)
	}
}

// TestProbeClassifiesATLSAlert proves a peer that ends the handshake with a
// TLS alert is recorded with the tls-alert class and not with a plain
// handshake failure (ADR 0004 lists tls-alert among the failure classes).
func TestProbeClassifiesATLSAlert(t *testing.T) {
	_, _, leaf := signedCertificate(t, leafTemplate([]string{"alert.test"}, 90*24*time.Hour), nil, nil)
	ca, _ := authority(t)
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(ca)

	tests := []struct {
		name   string
		config *tls.Config
	}{
		{
			// The server asks for a client certificate it cannot verify and
			// ends the handshake with an alert. The server is held to TLS 1.2
			// because in TLS 1.3 the client completes its handshake before the
			// server rejects the client certificate, so the alert would never
			// reach the probe.
			name: "the server refuses the client",
			config: &tls.Config{
				Certificates: []tls.Certificate{leaf},
				ClientAuth:   tls.RequireAndVerifyClientCert,
				ClientCAs:    clientCAs,
				MaxVersion:   tls.VersionTLS12,
			},
		},
		{
			// The server has no certificate to present and ends the handshake
			// with an alert.
			name: "the server has no certificate",
			config: &tls.Config{
				GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
					return nil, errors.New("no certificate for you")
				},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			host, port := serve(t, test.config)
			prober := &Prober{Clock: clock.Fixed{Time: testNow}, Timeout: 5 * time.Second}
			_, err := prober.Probe(context.Background(), host, port, "alert.test")
			if class(err) != ClassTLSAlert {
				t.Fatalf("alert probe class = %v (err=%v)", class(err), err)
			}
		})
	}
}

// TestClassifyHandshakeReadsTheTypedAlert proves a TLS alert is classified
// through the typed error the standard library hands back and not through the
// text of the message, so an alert is never recorded as a plain handshake
// failure.
func TestClassifyHandshakeReadsTheTypedAlert(t *testing.T) {
	alert := tls.AlertError(42) // 42 is bad_certificate (RFC 8446, section 6.2).
	if got := classifyHandshake(context.Background(), alert); got != ClassTLSAlert {
		t.Fatalf("typed TLS alert classified as %v, want %v", got, ClassTLSAlert)
	}
}
