package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	tests := []struct {
		name       string
		profile    string
		wantOutput string
		wantErr    string
	}{
		{
			name:       "default floor passes at boundary",
			profile:    "mode: set\nexample.com/internal/foo/a.go:1.1,1.2 7 1\nexample.com/internal/foo/a.go:2.1,2.2 3 0\n",
			wantOutput: "example.com/internal/foo: 70.0% (floor 70%)\n",
		},
		{
			name:       "default floor fails below boundary",
			profile:    "mode: set\nexample.com/internal/foo/a.go:1.1,1.2 6 1\nexample.com/internal/foo/a.go:2.1,2.2 4 0\n",
			wantOutput: "example.com/internal/foo: 60.0% (floor 70%)\n",
			wantErr:    "coverage below floor: example.com/internal/foo (60.0% < 70%)",
		},
		{
			name:       "renewal floor passes at boundary",
			profile:    "mode: set\nexample.com/internal/renewal/a.go:1.1,1.2 17 2\nexample.com/internal/renewal/a.go:2.1,2.2 3 0\n",
			wantOutput: "example.com/internal/renewal: 85.0% (floor 85%)\n",
		},
		{
			name:       "renewal floor fails below boundary",
			profile:    "mode: set\nexample.com/internal/renewal/a.go:1.1,1.2 16 1\nexample.com/internal/renewal/a.go:2.1,2.2 4 0\n",
			wantOutput: "example.com/internal/renewal: 80.0% (floor 85%)\n",
			wantErr:    "coverage below floor: example.com/internal/renewal (80.0% < 85%)",
		},
		{
			name:       "azurekv floor applies",
			profile:    "mode: set\nexample.com/internal/azurekv/a.go:1.1,1.2 7 1\nexample.com/internal/azurekv/a.go:2.1,2.2 3 0\n",
			wantOutput: "example.com/internal/azurekv: 70.0% (floor 80%)\n",
			wantErr:    "coverage below floor: example.com/internal/azurekv (70.0% < 80%)",
		},
		{
			name: "packages sorted and failures listed",
			profile: "mode: set\n" +
				"example.com/internal/z/a.go:1.1,1.2 1 1\n" +
				"example.com/internal/z/a.go:2.1,2.2 9 0\n" +
				"example.com/internal/a/a.go:1.1,1.2 5 1\n" +
				"example.com/internal/a/b.go:1.1,1.2 5 0\n",
			wantOutput: "example.com/internal/a: 50.0% (floor 70%)\n" +
				"example.com/internal/z: 10.0% (floor 70%)\n",
			wantErr: "coverage below floor: example.com/internal/a (50.0% < 70%), example.com/internal/z (10.0% < 70%)",
		},
		{
			name:       "zero statements counts as covered",
			profile:    "mode: set\nexample.com/internal/foo/a.go:1.1,1.2 0 0\n",
			wantOutput: "example.com/internal/foo: 100.0% (floor 70%)\n",
		},
		{
			name:    "empty profile",
			profile: "",
			wantErr: "empty coverage profile",
		},
		{
			name:    "header only",
			profile: "mode: set\n",
			wantErr: "empty coverage profile",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := check(strings.NewReader(tc.profile), &out)
			if got := out.String(); got != tc.wantOutput {
				t.Fatalf("output = %q, want %q", got, tc.wantOutput)
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || err.Error() != tc.wantErr {
				t.Fatalf("error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}
