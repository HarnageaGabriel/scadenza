package cli

import (
	"fmt"
	"io"

	"github.com/HarnageaGabriel/scadenza/internal/diff"
	"github.com/HarnageaGabriel/scadenza/internal/render"
	"github.com/HarnageaGabriel/scadenza/internal/safefile"
	"github.com/spf13/cobra"
)

const (
	// maxDiffInputBytes caps each snapshot read into memory.
	maxDiffInputBytes = 16 << 20
	// diffInputCode is the diagnostic reported when a snapshot cannot be used.
	diffInputCode = "SCD-0036"
)

func newDiffCommand(stdout, stderr io.Writer, dependencies ctDependencies, state *runState) *cobra.Command {
	var format string
	var failOnRegression bool
	command := &cobra.Command{
		Use:   "diff OLD.json NEW.json",
		Short: "Compare two scan snapshots",
		Args:  usageArgs(cobra.ExactArgs(2)),
		RunE: func(command *cobra.Command, args []string) error {
			if interrupted(command.Context()) {
				return &commandError{code: ExitInterrupted}
			}
			if format != "table" && format != "json" {
				emitDiagnostic(stderr, "SCD-0001", "--format must be table or json")
				return &commandError{code: ExitUsageError}
			}
			if args[0] == "-" || args[1] == "-" {
				emitDiagnostic(stderr, "SCD-0001", "diff reads two files; - is not accepted")
				return &commandError{code: ExitUsageError}
			}
			oldDocument, err := readDiffDocument(args[0])
			if err != nil {
				emitDiagnostic(stderr, diffInputCode, err.Error())
				return &commandError{code: ExitUsageError}
			}
			newDocument, err := readDiffDocument(args[1])
			if err != nil {
				emitDiagnostic(stderr, diffInputCode, err.Error())
				return &commandError{code: ExitUsageError}
			}
			result := diff.Compare(oldDocument, newDocument, dependencies.clock.Now().UTC())
			if err := writeDocument(command.Context(), stdout, state, func(writer io.Writer) error {
				return render.Diff(writer, format, result)
			}); err != nil {
				return err
			}
			if failOnRegression && len(result.Regressions) > 0 {
				return &commandError{code: ExitFindingsPresent}
			}
			return nil
		},
	}
	command.Flags().StringVar(&format, "format", "table", "output format: table or json")
	command.Flags().BoolVar(&failOnRegression, "fail-on-regression", false, "exit 3 when the diff reports a regression")
	return command
}

func readDiffDocument(path string) (diff.ScanDocument, error) {
	data, err := safefile.Read(path, maxDiffInputBytes)
	if err != nil {
		return diff.ScanDocument{}, err
	}
	document, err := diff.Decode(data)
	if err != nil {
		return diff.ScanDocument{}, fmt.Errorf("%s: %w", path, err)
	}
	return document, nil
}
