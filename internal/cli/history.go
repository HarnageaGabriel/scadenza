package cli

import (
	"io"
	"time"

	"github.com/HarnageaGabriel/scadenza/internal/ct"
	"github.com/HarnageaGabriel/scadenza/internal/diag"
	"github.com/HarnageaGabriel/scadenza/internal/history"
	"github.com/HarnageaGabriel/scadenza/internal/render"
	"github.com/spf13/cobra"
)

func newHistoryCommand(stdout, stderr io.Writer, dependencies ctDependencies, state *runState) *cobra.Command {
	var sourceNames []string
	var expired bool
	var format string
	var maxDuration time.Duration
	command := &cobra.Command{
		Use:   "history <domain>",
		Short: "Show Certificate Transparency renewal history for a domain",
		Args:  usageArgs(cobra.ExactArgs(1)),
		RunE: func(command *cobra.Command, args []string) error {
			if interrupted(command.Context()) {
				return &commandError{code: ExitInterrupted}
			}
			domain, err := ct.NormalizeDomain(args[0])
			if err != nil {
				emitDiagnostic(stderr, "SCD-0001", "")
				return &commandError{code: ExitUsageError}
			}
			if maxDuration < 0 {
				emitDiagnostic(stderr, "SCD-0001", "--max-duration must not be negative")
				return &commandError{code: ExitUsageError}
			}
			if format != "table" && format != "json" {
				emitDiagnostic(stderr, "SCD-0001", "--format must be table or json")
				return &commandError{code: ExitUsageError}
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
			ctx, cancelRun := deadlineContext(command.Context(), maxDuration)
			defer cancelRun()
			now := dependencies.clock.Now()
			certificates, used, truncated, shallow, diagnostics, deadlineHit, err := searchSources(ctx, stderr, chosen,
				ct.Query{Domain: domain, IncludeSubdomains: true, Now: now, IncludeExpired: expired})
			if interrupted(ctx) {
				return &commandError{code: ExitInterrupted}
			}
			if err != nil {
				if deadlineHit {
					emitDiagnostic(stderr, "SCD-0035", "the Certificate Transparency lookup stopped after "+maxDuration.String())
				}
				return &commandError{code: ExitSourceUnavailable}
			}
			certificates, _ = ct.Finalize(certificates, now, expired, 0)
			if truncated {
				item, _ := diag.Lookup("SCD-0034")
				diagnostics = append(diagnostics, item)
				emitDiagnostic(stderr, "SCD-0034", used[0]+" stopped at the entry cap")
			}
			if shallow {
				item, _ := diag.Lookup("SCD-0037")
				diagnostics = append(diagnostics, item)
				emitDiagnostic(stderr, "SCD-0037", used[0])
			}
			document := history.Build(certificates, history.Options{
				Domain:         domain,
				SourcesUsed:    used,
				IncludeExpired: expired && !shallow,
				Truncated:      truncated,
				Diagnostics:    diagnostics,
			}, now)
			if len(document.Groups) == 0 {
				item, _ := diag.Lookup("SCD-0005")
				document.Diagnostics = append(document.Diagnostics, item)
				emitDiagnostic(stderr, "SCD-0005", domain)
			}
			if err := writeDocument(command.Context(), stdout, state, func(writer io.Writer) error {
				return render.History(writer, format, document)
			}); err != nil {
				return err
			}
			return nil
		},
	}
	command.Flags().StringSliceVar(&sourceNames, "source", []string{"certspotter", "crtsh"}, "CT source order (certspotter, crtsh)")
	command.Flags().BoolVar(&expired, "expired", false, "include expired certificates")
	command.Flags().StringVar(&format, "format", "table", "output format: table or json")
	command.Flags().DurationVar(&maxDuration, "max-duration", 0, "maximum duration of the whole run (0 means no limit)")
	return command
}
