package httpx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestBodyCapAcceptsTheCapAndRejectsOneByteMore pins the promise that the
// CT clients accept a response body of at most 32 MiB and refuse a larger
// one with ErrBodyTooLarge. The cap is exactly 32 MiB, a body of exactly the
// cap is accepted, one byte more is refused, and a body well below the cap is
// accepted as well. See docs/adr/0003-ct-sources.md ("bounded 32 MiB
// bodies") and docs/network.md ("32 MiB body cap").
func TestBodyCapAcceptsTheCapAndRejectsOneByteMore(t *testing.T) {
	if MaxBodyBytes != 32<<20 {
		t.Fatalf("MaxBodyBytes = %d, want %d", MaxBodyBytes, int64(32<<20))
	}
	tests := []struct {
		name    string
		size    int64
		wantErr error
	}{
		{"well below the cap", 20 << 20, nil},
		{"exactly the cap", MaxBodyBytes, nil},
		{"one byte over the cap", MaxBodyBytes + 1, ErrBodyTooLarge},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := sizedBodyServer(test.size)
			defer server.Close()
			client := &Client{HTTP: server.Client(), MaxAttempts: 1, Sleep: func(context.Context, time.Duration) error { return nil }}
			request, _ := http.NewRequest(http.MethodGet, server.URL, nil)
			status, _, body, err := client.Do(context.Background(), request)
			if test.wantErr != nil {
				if !errors.Is(err, test.wantErr) {
					t.Fatalf("error = %v, want %v", err, test.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			if status != http.StatusOK {
				t.Fatalf("status = %d, want %d", status, http.StatusOK)
			}
			if int64(len(body)) != test.size {
				t.Fatalf("body = %d bytes, want %d", len(body), test.size)
			}
		})
	}
}

// sizedBodyServer answers every request with a body of exactly size bytes.
// The body is written in chunks so that the test does not hold a second copy
// of it in memory.
func sizedBodyServer(size int64) *httptest.Server {
	chunk := make([]byte, 1<<20)
	return httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		for remaining := size; remaining > 0; {
			piece := chunk
			if remaining < int64(len(piece)) {
				piece = piece[:int(remaining)]
			}
			if _, err := writer.Write(piece); err != nil {
				return
			}
			remaining -= int64(len(piece))
		}
	}))
}
