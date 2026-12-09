package ct

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestCrtSHQueryUsesWildcardForSubdomains pins the promise that crt.sh is
// asked for the wildcard term when subdomains are included and for the bare
// domain when they are not. The wildcard is percent encoded on the wire, so
// the sent query carries "q=%25.example.com" and the decoded value is
// "%.example.com"; without subdomains the sent query carries the bare
// domain. See docs/network.md ("GET / with q=<domain> (or q=%.domain when
// subdomains are included) and output=json").
func TestCrtSHQueryUsesWildcardForSubdomains(t *testing.T) {
	tests := []struct {
		name              string
		includeSubdomains bool
		wantTerm          string
		wantRawQuery      string
	}{
		{"with subdomains", true, "%.example.com", "q=%25.example.com"},
		{"without subdomains", false, "example.com", "q=example.com"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var term, rawQuery string
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				term = request.URL.Query().Get("q")
				rawQuery = request.URL.RawQuery
				_, _ = writer.Write([]byte("[]"))
			}))
			defer server.Close()
			client := testClient(nil)
			_, err := (&CrtSH{Client: client, URL: server.URL}).Search(context.Background(), Query{
				Domain:            "example.com",
				IncludeSubdomains: test.includeSubdomains,
			})
			if err != nil {
				t.Fatalf("Search: %v", err)
			}
			if term != test.wantTerm {
				t.Fatalf("decoded q = %q, want %q", term, test.wantTerm)
			}
			if !strings.Contains(rawQuery, test.wantRawQuery) {
				t.Fatalf("raw query = %q, want it to carry %q", rawQuery, test.wantRawQuery)
			}
			if !test.includeSubdomains && strings.Contains(rawQuery, "%25") {
				t.Fatalf("raw query = %q, want no wildcard term", rawQuery)
			}
		})
	}
}

// TestDecodeCrtSHNameValueSplitsOnNewline pins the promise that the crt.sh
// name_value field lists the names of one issuance separated by newlines, so
// every name becomes a subject name of its own. The recorded shape in
// testdata/ct/crtsh-sample.json carries "example.com\nwww.example.com" and
// must decode to the two names example.com and www.example.com, not to one
// name that still holds the separator and not to a split on commas. See
// docs/cli/ct.md ("Subject names are lowercased, deduplicated, and sorted").
func TestDecodeCrtSHNameValueSplitsOnNewline(t *testing.T) {
	tests := []struct {
		name       string
		nameValue  string
		commonName string
		wantNames  []string
	}{
		{"one name", "example.com", "", []string{"example.com"}},
		{"two names", "example.com\nwww.example.com", "", []string{"example.com", "www.example.com"}},
		{"two names and a common name", "example.com\nwww.example.com", "example.com", []string{"example.com", "www.example.com"}},
		{"three names", "example.com\nwww.example.com\napi.example.com", "", []string{"api.example.com", "example.com", "www.example.com"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			record := fmt.Sprintf(`[{"issuer_ca_id":1,"issuer_name":"CA","common_name":%q,"name_value":%q,`+
				`"id":1,"not_before":"2026-01-01T00:00:00","not_after":"2026-04-01T00:00:00","serial_number":"A"}]`,
				test.commonName, test.nameValue)
			certificates, err := decodeCrtSH([]byte(record))
			if err != nil {
				t.Fatalf("decodeCrtSH: %v", err)
			}
			if len(certificates) != 1 {
				t.Fatalf("decoded %d certificates, want 1", len(certificates))
			}
			for _, name := range certificates[0].SubjectNames {
				if strings.ContainsAny(name, "\n,") {
					t.Fatalf("subject name %q still holds a separator", name)
				}
			}
			if diff := cmp.Diff(test.wantNames, sortedUnique(certificates[0].SubjectNames)); diff != "" {
				t.Fatalf("subject names differ (-want +got):\n%s", diff)
			}
		})
	}
}

// sortedUnique returns the sorted distinct names of a subject name list.
func sortedUnique(names []string) []string {
	seen := map[string]bool{}
	for _, name := range names {
		seen[name] = true
	}
	result := make([]string, 0, len(seen))
	for name := range seen {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}
