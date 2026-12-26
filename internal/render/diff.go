package render

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/HarnageaGabriel/scadenza/internal/diff"
)

// Diff writes a scadenza.diff/v1 result as table or JSON.
func Diff(writer io.Writer, format string, result diff.Result) error {
	switch format {
	case "json":
		normalizeDiffResult(&result)
		encoder := json.NewEncoder(writer)
		// JSON is data, not display: the same rules as scan JSON apply.
		encoder.SetEscapeHTML(false)
		return encoder.Encode(result)
	case "table":
		return writeDiffTable(writer, result)
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}

func normalizeDiffResult(result *diff.Result) {
	result.Added = emptyIfNil(result.Added)
	result.Removed = emptyIfNil(result.Removed)
	result.Changed = emptyIfNil(result.Changed)
	result.FindingsAdded = emptyIfNil(result.FindingsAdded)
	result.FindingsResolved = emptyIfNil(result.FindingsResolved)
	result.Regressions = emptyIfNil(result.Regressions)
	result.Coverage.ChangedSources = emptyIfNil(result.Coverage.ChangedSources)
	for index := range result.Added {
		result.Added[index] = normalizeDiffCertificate(result.Added[index])
	}
	for index := range result.Removed {
		result.Removed[index] = normalizeDiffCertificate(result.Removed[index])
	}
	for index := range result.Changed {
		result.Changed[index].Old = normalizeDiffCertificate(result.Changed[index].Old)
		result.Changed[index].New = normalizeDiffCertificate(result.Changed[index].New)
	}
	for index := range result.FindingsAdded {
		result.FindingsAdded[index].Names = emptyIfNil(result.FindingsAdded[index].Names)
	}
	for index := range result.FindingsResolved {
		result.FindingsResolved[index].Names = emptyIfNil(result.FindingsResolved[index].Names)
	}
	for index := range result.Regressions {
		result.Regressions[index].Names = emptyIfNil(result.Regressions[index].Names)
	}
}

func normalizeDiffCertificate(certificate diff.Certificate) diff.Certificate {
	certificate.Names = emptyIfNil(certificate.Names)
	certificate.Owners = emptyIfNil(certificate.Owners)
	return certificate
}

func writeDiffTable(writer io.Writer, result diff.Result) error {
	output := newTableWriter(writer)
	if _, err := fmt.Fprintf(output, "DIFF old_generated_at=%s new_generated_at=%s\n",
		diffTime(result.OldGeneratedAt), diffTime(result.NewGeneratedAt)); err != nil {
		return err
	}
	if len(result.Added) > 0 {
		if _, err := fmt.Fprintln(output, "ADDED"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(output, "FINGERPRINT\tNAMES\tMODE\tHEALTH\tPUBLIC\tOWNERS"); err != nil {
			return err
		}
		if err := writeDiffCertificates(output, result.Added); err != nil {
			return err
		}
	}
	if len(result.Removed) > 0 {
		if _, err := fmt.Fprintln(output, "REMOVED"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(output, "FINGERPRINT\tNAMES\tMODE\tHEALTH\tPUBLIC\tOWNERS"); err != nil {
			return err
		}
		if err := writeDiffCertificates(output, result.Removed); err != nil {
			return err
		}
	}
	if len(result.Changed) > 0 {
		if _, err := fmt.Fprintln(output, "CHANGED"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(output, "FINGERPRINT\tNAMES\tFIELD\tOLD\tNEW"); err != nil {
			return err
		}
		for _, changed := range result.Changed {
			names := changed.New.Names
			if len(names) == 0 {
				names = changed.Old.Names
			}
			fields := changedFields(changed)
			for _, field := range fields {
				if _, err := fmt.Fprintf(output, "%s\t%s\t%s\t%s\t%s\n",
					sanitizeCell(displayFingerprint(changed.Fingerprint)),
					sanitizeCell(displayNames(names)),
					sanitizeCell(field.name),
					sanitizeCell(field.old),
					sanitizeCell(field.new),
				); err != nil {
					return err
				}
			}
		}
	}
	if err := writeDiffFindings(output, "FINDINGS ADDED", result.FindingsAdded); err != nil {
		return err
	}
	if err := writeDiffFindings(output, "FINDINGS RESOLVED", result.FindingsResolved); err != nil {
		return err
	}
	if len(result.Regressions) > 0 {
		if _, err := fmt.Fprintln(output, "REGRESSIONS"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(output, "KIND\tFINGERPRINT\tNAMES\tDETAIL"); err != nil {
			return err
		}
		for _, regression := range result.Regressions {
			if _, err := fmt.Fprintf(output, "%s\t%s\t%s\t%s\n",
				sanitizeCell(regression.Kind),
				sanitizeCell(displayFingerprint(regression.Fingerprint)),
				sanitizeCell(displayNames(regression.Names)),
				sanitizeCell(regression.Detail),
			); err != nil {
				return err
			}
		}
	}
	if result.Coverage.CoverageDecreased {
		sources := "-"
		if len(result.Coverage.ChangedSources) > 0 {
			changed := make([]string, 0, len(result.Coverage.ChangedSources))
			for _, source := range result.Coverage.ChangedSources {
				changed = append(changed, source.Name+":"+source.Old+"->"+source.New)
			}
			sources = strings.Join(changed, ",")
		}
		if _, err := fmt.Fprintf(output, "COVERAGE decreased old_ratio=%.2f%% new_ratio=%.2f%% sources=%s\n",
			result.Coverage.OldRatio*100, result.Coverage.NewRatio*100, sanitizeCell(sources)); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(output, "SUMMARY added=%d removed=%d changed=%d regressions=%d\n",
		result.Summary.Added, result.Summary.Removed, result.Summary.Changed, result.Summary.Regressions); err != nil {
		return err
	}
	return output.Flush()
}

func writeDiffCertificates(output *tableWriter, certificates []diff.Certificate) error {
	for _, certificate := range certificates {
		if _, err := fmt.Fprintf(output, "%s\t%s\t%s\t%s\t%s\t%s\n",
			sanitizeCell(displayFingerprint(certificate.Fingerprint)),
			sanitizeCell(displayNames(certificate.Names)),
			sanitizeCell(certificate.Renewal.Mode),
			sanitizeCell(certificate.Renewal.Health),
			publicText(certificate.Public),
			sanitizeCell(displayOwners(certificate.Owners)),
		); err != nil {
			return err
		}
	}
	return nil
}

func writeDiffFindings(output *tableWriter, title string, findings []diff.Finding) error {
	if len(findings) == 0 {
		return nil
	}
	if _, err := fmt.Fprintln(output, title); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(output, "KIND\tFINGERPRINT\tNAMES\tDETAIL"); err != nil {
		return err
	}
	for _, finding := range findings {
		if _, err := fmt.Fprintf(output, "%s\t%s\t%s\t%s\n",
			sanitizeCell(finding.Kind),
			sanitizeCell(displayFingerprint(finding.Fingerprint)),
			sanitizeCell(displayNames(finding.Names)),
			sanitizeCell(finding.Detail),
		); err != nil {
			return err
		}
	}
	return nil
}

type diffField struct {
	name string
	old  string
	new  string
}

func changedFields(changed diff.Changed) []diffField {
	fields := []diffField{}
	if changed.Old.Renewal.Mode != changed.New.Renewal.Mode {
		fields = append(fields, diffField{"renewal.mode", changed.Old.Renewal.Mode, changed.New.Renewal.Mode})
	}
	if changed.Old.Renewal.Health != changed.New.Renewal.Health {
		fields = append(fields, diffField{"renewal.health", changed.Old.Renewal.Health, changed.New.Renewal.Health})
	}
	if publicText(changed.Old.Public) != publicText(changed.New.Public) {
		fields = append(fields, diffField{"public", publicText(changed.Old.Public), publicText(changed.New.Public)})
	}
	if displayOwners(changed.Old.Owners) != displayOwners(changed.New.Owners) {
		fields = append(fields, diffField{"owners", displayOwners(changed.Old.Owners), displayOwners(changed.New.Owners)})
	}
	if changed.Old.CorrelationMethod != changed.New.CorrelationMethod {
		fields = append(fields, diffField{"correlation_method", changed.Old.CorrelationMethod, changed.New.CorrelationMethod})
	}
	if len(fields) == 0 {
		fields = append(fields, diffField{"changed", "-", "-"})
	}
	return fields
}

func diffTime(value time.Time) string {
	return value.UTC().Format(time.RFC3339)
}
