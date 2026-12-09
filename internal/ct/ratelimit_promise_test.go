package ct

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestCertSpotterRateLimitWaitsForRetryAfter pins the promise that a rate
// limited answer is retried exactly once and that the wait is the delay the
// server asked for: the Retry-After value of five seconds is waited once and
// the source is then reported as rate limited so the caller can fall back.
// The wait must be the requested delay and not the backoff of the HTTP
// client, and a source that never retries would hide the quota answer. See
// docs/cli/ct.md ("On HTTP 429 the Retry-After delay (seconds or HTTP-date,
// clamped to 30s) is honored for one retry, then the source is reported
// rate-limited (SCD-0003) and fallback applies") and docs/network.md
// ("three attempts, plus one more after HTTP 429 with Retry-After clamped to
// 30 s").
func TestCertSpotterRateLimitWaitsForRetryAfter(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		requests++
		writer.Header().Set("Retry-After", "5")
		writer.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()
	var slept []time.Duration
	_, err := (&CertSpotter{Client: testClient(&slept), URL: server.URL}).Search(context.Background(), Query{Domain: "example.com"})
	if Kind(err) != RateLimited {
		t.Fatalf("error = %v, kind = %s, want %s", err, Kind(err), RateLimited)
	}
	if requests != 2 {
		t.Fatalf("the server saw %d requests, want 2", requests)
	}
	if len(slept) != 1 || slept[0] != 5*time.Second {
		t.Fatalf("slept = %v, want one wait of 5s", slept)
	}
}
