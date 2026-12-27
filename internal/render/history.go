package render

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/HarnageaGabriel/scadenza/internal/history"
)

// History writes a renewal history document as table or JSON.
func History(writer io.Writer, format string, document history.Document) error {
	switch format {
	case "json":
		document.SourcesUsed = emptyIfNil(document.SourcesUsed)
		document.Groups = emptyIfNil(document.Groups)
		document.Diagnostics = emptyIfNil(document.Diagnostics)
		for index := range document.Groups {
			document.Groups[index].Names = emptyIfNil(document.Groups[index].Names)
			document.Groups[index].Issuers = emptyIfNil(document.Groups[index].Issuers)
			document.Groups[index].IntervalsDays = emptyIfNil(document.Groups[index].IntervalsDays)
		}
		encoder := json.NewEncoder(writer)
		// JSON is data, not display: the same rules as the other documents.
		encoder.SetEscapeHTML(false)
		return encoder.Encode(document)
	case "table":
		return writeHistoryTable(writer, document)
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}

func writeHistoryTable(writer io.Writer, document history.Document) error {
	output := newTableWriter(writer)
	if _, err := fmt.Fprintf(output, "HISTORY domain=%s sources=%s depth=%s\n",
		sanitizeCell(document.Domain),
		sanitizeCell(strings.Join(document.SourcesUsed, ",")),
		sanitizeCell(document.SourceDepth),
	); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(output, "NAMES\tISSUANCES\tFIRST ISSUED\tLAST ISSUED\tLIFETIME\tMEDIAN DAYS\tREGULAR\tISSUERS"); err != nil {
		return err
	}
	for _, group := range document.Groups {
		regular := "-"
		if group.Regular != nil {
			if *group.Regular {
				regular = "yes"
			} else {
				regular = "no"
			}
		}
		shortIssuers := make([]string, 0, len(group.Issuers))
		for _, issuer := range group.Issuers {
			shortIssuers = append(shortIssuers, displayIssuer(issuer))
		}
		issuers := displayNames(shortIssuers)
		if issuers == "" {
			issuers = "-"
		}
		if _, err := fmt.Fprintf(output, "%s\t%d\t%s\t%s\t%d\t%d\t%s\t%s\n",
			sanitizeCell(displayNames(group.Names)),
			group.Issuances,
			group.FirstNotBefore.UTC().Format("2006-01-02"),
			group.LastNotBefore.UTC().Format("2006-01-02"),
			group.CurrentLifetimeDays,
			group.MedianIntervalDays,
			regular,
			sanitizeCell(issuers),
		); err != nil {
			return err
		}
	}
	if document.SourceDepth == history.SourceDepthUnexpiredOnly {
		if _, err := fmt.Fprintln(output, "NOTE older renewals are not visible with this source; use --source crtsh --expired to include expired certificates"); err != nil {
			return err
		}
	}
	if document.Truncated {
		if _, err := fmt.Fprintln(output, "TRUNCATED the source stopped at its entry cap; the history is incomplete"); err != nil {
			return err
		}
	}
	return output.Flush()
}
