package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/HarnageaGabriel/scadenza/internal/azurekv"
	"github.com/HarnageaGabriel/scadenza/internal/clock"
	"github.com/HarnageaGabriel/scadenza/internal/ct"
	"github.com/HarnageaGabriel/scadenza/internal/diag"
	"github.com/HarnageaGabriel/scadenza/internal/httpx"
	"github.com/HarnageaGabriel/scadenza/internal/kube"
	"github.com/HarnageaGabriel/scadenza/internal/render"
	"github.com/HarnageaGabriel/scadenza/internal/tlsprobe"
	"github.com/HarnageaGabriel/scadenza/internal/version"
	"github.com/spf13/cobra"
)

type ctDependencies struct {
	clock     clock.Clock
	sources   map[string]ct.Source
	prober    hostProber
	loadKube  kubeLoader
	loadAzure azureLoader
}

// kubeLoader builds a read-only Kubernetes source from CLI options. It is
// injectable so tests can run without a cluster.
type (
	kubeLoader   func(load kube.LoadOptions, scan kube.Options) (kube.Source, error)
	azureLoader  func(load azurekv.LoadOptions) (azurekv.Source, error)
	commandError struct {
		code int
		err  error
	}
)

func (e *commandError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return "command failed"
}
func (e *commandError) Unwrap() error { return e.err }

// usageArgs wraps a cobra argument validator so its failures exit as usage errors.
func usageArgs(validate cobra.PositionalArgs) cobra.PositionalArgs {
	return func(command *cobra.Command, args []string) error {
		if err := validate(command, args); err != nil {
			return &commandError{code: ExitUsageError, err: err}
		}
		return nil
	}
}

func productionCTDependencies() ctDependencies {
	userAgent := version.Current().Version
	certClient := httpx.New(userAgent, httpx.NewIntervalLimiter(time.Second))
	crtClient := httpx.New(userAgent, httpx.NewIntervalLimiter(12*time.Second))
	return ctDependencies{clock: clock.System{}, sources: map[string]ct.Source{
		"certspotter": &ct.CertSpotter{Client: certClient, URL: "https://api.certspotter.com/v1/issuances", APIKey: os.Getenv("SCADENZA_CERTSPOTTER_KEY")},
		"crtsh":       &ct.CrtSH{Client: crtClient, URL: "https://crt.sh/"},
	}, prober: tlsprobe.New(), loadKube: kube.Load, loadAzure: azurekv.Load}
}

func newCTCommand(stdout, stderr io.Writer, dependencies ctDependencies, state *runState) *cobra.Command {
	var sourceNames []string
	var includeSubdomains, expired bool
	var format string
	var maximum int
	var maxDuration time.Duration
	var nowFlag string
	command := &cobra.Command{
		Use: "ct <domain>", Short: "List certificates issued for a domain", Args: usageArgs(cobra.ExactArgs(1)),
		RunE: func(command *cobra.Command, args []string) error {
			if interrupted(command.Context()) {
				// The run was interrupted before the body started working, so
				// it writes nothing at all: no document and no diagnostic.
				return &commandError{code: ExitInterrupted}
			}
			domain, err := ct.NormalizeDomain(args[0])
			if err != nil {
				emitDiagnostic(stderr, "SCD-0001", "")
				return &commandError{code: ExitUsageError}
			}
			if maximum < 1 {
				emitDiagnostic(stderr, "SCD-0001", "--max-results must be positive")
				return &commandError{code: ExitUsageError}
			}
			if maxDuration < 0 {
				emitDiagnostic(stderr, "SCD-0001", "--max-duration must not be negative")
				return &commandError{code: ExitUsageError}
			}
			if format != "table" && format != "json" && format != "csv" {
				emitDiagnostic(stderr, "SCD-0001", "--format must be table, json, or csv")
				return &commandError{code: ExitUsageError}
			}
			evaluationClock := dependencies.clock
			if strings.TrimSpace(nowFlag) != "" {
				parsed, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(nowFlag))
				if parseErr != nil {
					emitDiagnostic(stderr, "SCD-0001", "--now must be an RFC 3339 timestamp")
					return &commandError{code: ExitUsageError}
				}
				evaluationClock = clock.Fixed{Time: parsed}
			}
			chosen := make([]ct.Source, 0, len(sourceNames))
			for _, name := range sourceNames {
				source, ok := dependencies.sources[name]
				if !ok {
					emitDiagnostic(stderr, "SCD-0001", "unknown source "+name)
					return &commandError{code: ExitUsageError}
				}
				chosen = append(chosen, source)
			}
			// The maximum duration starts when the command body starts
			// working, so the deadline is derived here and not at process
			// start. An interrupt still wins: the interrupt cancels the run
			// context and its cause propagates.
			ctx, cancelRun := deadlineContext(command.Context(), maxDuration)
			defer cancelRun()
			certificates, used, _, shallow, diagnostics, deadlineHit, err := searchSources(ctx, stderr, chosen, ct.Query{Domain: domain, IncludeSubdomains: includeSubdomains, Limit: maximum + 1, Now: dependencies.clock.Now(), IncludeExpired: expired})
			if interrupted(ctx) {
				return &commandError{code: ExitInterrupted}
			}
			if err != nil {
				if deadlineHit {
					// No source produced data, so the lookup reports no
					// result and the deadline is reported once.
					emitDiagnostic(stderr, "SCD-0035", "the Certificate Transparency lookup stopped after "+maxDuration.String())
				}
				return &commandError{code: ExitSourceUnavailable}
			}
			if shallow {
				item, _ := diag.Lookup("SCD-0037")
				diagnostics = append(diagnostics, item)
				emitDiagnostic(stderr, "SCD-0037", used[0])
			}
			now := evaluationClock.Now()
			certificates, truncated := ct.Finalize(certificates, now, expired, maximum)
			if truncated {
				item, _ := diag.Lookup("SCD-0006")
				diagnostics = append(diagnostics, item)
				emitDiagnostic(stderr, "SCD-0006", fmt.Sprint(maximum))
			}
			if len(certificates) == 0 {
				item, _ := diag.Lookup("SCD-0005")
				diagnostics = append(diagnostics, item)
				emitDiagnostic(stderr, "SCD-0005", domain)
			}
			document := render.CTDocument{SchemaVersion: "scadenza.ct/v1", Domain: domain, GeneratedAt: now.UTC(), SourcesUsed: used, Certificates: certificates, Diagnostics: diagnostics}
			if err := writeDocument(command.Context(), stdout, state, func(writer io.Writer) error {
				return render.CT(writer, format, document)
			}); err != nil {
				return err
			}
			return nil
		},
	}
	command.Flags().StringSliceVar(&sourceNames, "source", []string{"certspotter", "crtsh"}, "CT source order (certspotter, crtsh)")
	command.Flags().BoolVar(&includeSubdomains, "include-subdomains", true, "include subdomains")
	command.Flags().BoolVar(&expired, "expired", false, "include expired certificates")
	command.Flags().StringVar(&format, "format", "table", "output format: table, json, csv")
	command.Flags().IntVar(&maximum, "max-results", 1000, "maximum certificates to print")
	command.Flags().DurationVar(&maxDuration, "max-duration", 0, "maximum duration of the whole run (0 means no limit)")
	command.Flags().StringVar(&nowFlag, "now", "", "evaluation instant as an RFC 3339 timestamp; defaults to the current time")
	return command
}

// searchSources queries the chosen sources in order and returns the first
// successful result, recording the source diagnostics and fallbacks.
func searchSources(ctx context.Context, stderr io.Writer, chosen []ct.Source, query ct.Query) (certificates []ct.Certificate, used []string, truncated bool, shallow bool, diagnostics []diag.Diagnostic, deadlineHit bool, err error) {
	diagnostics = []diag.Diagnostic{}
	rateLimitHinted := false
	for index, source := range chosen {
		certificates, truncated, shallow, err = searchCT(ctx, source, query)
		if interrupted(ctx) {
			return nil, nil, false, false, diagnostics, false, err
		}
		if err == nil {
			return certificates, []string{source.Name()}, truncated, shallow, diagnostics, false, nil
		}
		if deadlineExceeded(ctx) {
			// The run reached its maximum duration, so the source did not
			// answer. The deadline diagnostic says so, and no source is
			// reported as unavailable because of it.
			return nil, nil, false, false, diagnostics, true, err
		}
		code := sourceErrorCode(err)
		diagnostic, _ := diag.Lookup(code)
		diagnostics = append(diagnostics, diagnostic)
		emitDiagnostic(stderr, code, sourceDiagnosticDetail(err, source.Name()))
		emitCertSpotterRateLimitHint(stderr, code, source.Name(), &rateLimitHinted)
		if index < len(chosen)-1 {
			fallback, _ := diag.Lookup("SCD-0007")
			diagnostics = append(diagnostics, fallback)
			emitDiagnostic(stderr, "SCD-0007", source.Name()+" -> "+chosen[index+1].Name())
		}
	}
	return certificates, nil, false, false, diagnostics, false, err
}

func sourceErrorCode(err error) string {
	switch ct.Kind(err) {
	case ct.RateLimited:
		return "SCD-0003"
	case ct.Malformed:
		return "SCD-0004"
	default:
		return "SCD-0002"
	}
}

// sourceDiagnosticDetail appends a fixed reason to an unavailable source name:
// the HTTP status code or the word timeout. It never includes server text.
func sourceDiagnosticDetail(err error, source string) string {
	var sourceErr *ct.SourceError
	if !errors.As(err, &sourceErr) || sourceErr.Kind != ct.Unavailable {
		return source
	}
	if sourceErr.Status != 0 {
		return fmt.Sprintf("%s (HTTP %d)", source, sourceErr.Status)
	}
	if sourceErr.Timeout {
		return source + " (timeout)"
	}
	return source
}

func emitDiagnostic(writer io.Writer, code, detail string) {
	emitDiagnosticSeverity(writer, code, detail, "")
}

func emitDiagnosticSeverity(writer io.Writer, code, detail string, severity diag.Severity) {
	item, ok := diag.Lookup(code)
	if !ok {
		return
	}
	if severity != "" {
		item.Severity = severity
	}
	suffix := ""
	if strings.TrimSpace(detail) != "" {
		suffix = ": " + render.SafeText(detail)
	}
	// The line starts with the diagnostic code, so the untrusted detail is
	// never the first thing on a line, and SafeText keeps the detail from
	// carrying a line break, a terminal escape, or a forged log line of its
	// own.
	_, _ = fmt.Fprintf(writer, "%s [%s] %s%s\n", item.Code, item.Severity, item.Summary, suffix)
}

// emitCertSpotterRateLimitHint prints the once-per-run stderr hint for a Cert
// Spotter rate limit. The key value itself is never printed.
func emitCertSpotterRateLimitHint(writer io.Writer, code, source string, hinted *bool) {
	if *hinted || code != "SCD-0003" || source != "certspotter" {
		return
	}
	*hinted = true
	hint := "hint: a fallback Certificate Transparency source can be less complete, so renewal mode may show as unknown"
	if os.Getenv("SCADENZA_CERTSPOTTER_KEY") == "" {
		hint = "hint: set SCADENZA_CERTSPOTTER_KEY or retry later; a fallback Certificate Transparency source can be less complete, so renewal mode may show as unknown"
	}
	_, _ = fmt.Fprintln(writer, hint)
}

func exitCode(err error) int {
	var commandErr *commandError
	if errors.As(err, &commandErr) {
		return commandErr.code
	}
	return ExitInternalError
}
