package render

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/HarnageaGabriel/scadenza/internal/diag"
	"github.com/HarnageaGabriel/scadenza/internal/inventory"
	"github.com/HarnageaGabriel/scadenza/internal/owner"
	"github.com/HarnageaGabriel/scadenza/internal/renewal"
)

// Table grouping modes for --group-by.
const (
	// GroupNone prints certificates in their deterministic order.
	GroupNone = "none"
	// GroupOwner groups table rows by the first declared owner.
	GroupOwner = "owner"
	// GroupNames groups table rows by the first certificate name.
	GroupNames = "names"
)

// ScanDocument is the stable scadenza.scan/v1 JSON envelope.
type ScanDocument struct {
	SchemaVersion string                  `json:"schema_version"`
	GeneratedAt   time.Time               `json:"generated_at"`
	Domains       []string                `json:"domains"`
	SourcesUsed   []string                `json:"sources_used"`
	Certificates  []inventory.Certificate `json:"certificates"`
	Findings      []inventory.Finding     `json:"findings"`
	Unresolved    []inventory.Unresolved  `json:"unresolved"`
	ProbeErrors   []inventory.ProbeError  `json:"probe_errors"`
	Diagnostics   []diag.Diagnostic       `json:"diagnostics"`
	// Owners is the M4b per-owner renewal workload summary.
	Owners   []renewal.OwnerSummary `json:"owners"`
	Coverage inventory.Coverage     `json:"coverage"`
}

// Scan writes a scan document as table, JSON, or CSV in the default grouping.
func Scan(writer io.Writer, format string, document ScanDocument) error {
	return ScanGrouped(writer, format, document, GroupNone)
}

// ScanGrouped is Scan with a table grouping mode. The grouping never changes
// JSON or CSV; it only reorders and labels the table rows.
func ScanGrouped(writer io.Writer, format string, document ScanDocument, groupBy string) error {
	for index := range document.Certificates {
		if document.Certificates[index].Renewal.Mode == "" {
			document.Certificates[index].Renewal.Mode = renewal.ModeUnknown
		}
		if document.Certificates[index].Renewal.Health == "" {
			document.Certificates[index].Renewal.Health = renewal.HealthUnknown
		}
	}
	switch format {
	case "json":
		document.Domains = emptyIfNil(document.Domains)
		document.SourcesUsed = emptyIfNil(document.SourcesUsed)
		document.Certificates = emptyIfNil(document.Certificates)
		document.Findings = emptyIfNil(document.Findings)
		document.Unresolved = emptyIfNil(document.Unresolved)
		document.ProbeErrors = emptyIfNil(document.ProbeErrors)
		document.Diagnostics = emptyIfNil(document.Diagnostics)
		document.Owners = emptyIfNil(document.Owners)
		document.Coverage.Sources = emptyIfNil(document.Coverage.Sources)
		for index := range document.Certificates {
			document.Certificates[index].Names = emptyIfNil(document.Certificates[index].Names)
			document.Certificates[index].Observations = emptyIfNil(document.Certificates[index].Observations)
			document.Certificates[index].Owners = emptyIfNil(document.Certificates[index].Owners)
			document.Certificates[index].Renewal.Evidence = emptyIfNil(document.Certificates[index].Renewal.Evidence)
			document.Certificates[index].Renewal.Risks = emptyIfNil(document.Certificates[index].Renewal.Risks)
		}
		for index := range document.Findings {
			document.Findings[index].Names = emptyIfNil(document.Findings[index].Names)
		}
		encoder := json.NewEncoder(writer)
		// JSON is data, not display: it must carry the exact values a consumer
		// reads back, so it is never truncated or sanitized. HTML escaping stays
		// off because a JSON consumer is not a browser, and escaping would
		// rewrite legitimate characters such as <, >, and &. The encoder always
		// escapes control characters itself, so the output stays one valid
		// document.
		encoder.SetEscapeHTML(false)
		return encoder.Encode(document)
	case "csv":
		return writeScanCSV(writer, document.Certificates)
	case "table":
		return writeScanTable(writer, document, groupBy)
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}

func writeScanCSV(writer io.Writer, certificates []inventory.Certificate) error {
	output := csv.NewWriter(writer)
	if err := output.Write([]string{"fingerprint_sha256", "serial", "names", "issuer", "not_before", "not_after", "lifetime_days", "verdict_100d", "public", "source", "location", "detail", "owners"}); err != nil {
		return err
	}
	for _, certificate := range certificates {
		observations := certificate.Observations
		if len(observations) == 0 {
			observations = []inventory.Observation{{}}
		}
		for _, observation := range observations {
			// Every text cell is sanitized first, so a record is always exactly
			// one physical line, and then guarded against formula injection.
			row := []string{
				csvCell(certificate.Fingerprint),
				csvCell(certificate.Serial),
				csvCell(strings.Join(certificate.Names, " ")),
				csvCell(certificate.Issuer),
				certificate.NotBefore.Format(time.RFC3339),
				certificate.NotAfter.Format(time.RFC3339),
				strconv.Itoa(certificate.LifetimeDays),
				csvCell(certificate.Verdict100D),
				publicText(certificate.Public),
				csvCell(observation.Source),
				csvCell(observation.Location),
				csvCell(observation.Detail),
				csvCell(displayOwners(certificate.Owners)),
			}
			if err := output.Write(row); err != nil {
				return err
			}
		}
	}
	output.Flush()
	return output.Error()
}

func writeScanTable(writer io.Writer, document ScanDocument, groupBy string) error {
	certificates := newTableWriter(writer)
	if _, err := fmt.Fprintln(certificates, "FINGERPRINT SHA256\tSERIAL\tDAYS\t100D\tMODE\tHEALTH\tPUBLIC\tOBSERVATIONS\tISSUER\tNAMES\tOWNERS"); err != nil {
		return err
	}
	for _, row := range groupedCertificates(document.Certificates, groupBy) {
		if row.header != "" {
			if _, err := fmt.Fprintln(certificates, sanitizeCell(row.header)); err != nil {
				return err
			}
		}
		certificate := row.certificate
		if _, err := fmt.Fprintf(certificates, "%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			sanitizeCell(displayFingerprint(certificate.Fingerprint)),
			sanitizeCell(capRunes(certificate.Serial, abbrevColumns)),
			certificate.LifetimeDays,
			sanitizeCell(certificate.Verdict100D),
			sanitizeCell(string(certificate.Renewal.Mode)),
			sanitizeCell(string(certificate.Renewal.Health)),
			publicText(certificate.Public),
			sanitizeCell(displayObservations(certificate.Observations)),
			sanitizeCell(displayIssuer(certificate.Issuer)),
			sanitizeCell(displayNames(certificate.Names)),
			sanitizeCell(displayOwners(certificate.Owners)),
		); err != nil {
			return err
		}
	}
	if err := certificates.Flush(); err != nil {
		return err
	}
	if err := writeFindings(writer, document.Findings); err != nil {
		return err
	}
	if err := writeRisks(writer, document.Certificates); err != nil {
		return err
	}
	if err := writeRenewalLine(writer, document.Certificates); err != nil {
		return err
	}
	return writeCoverageLine(writer, document.Coverage)
}

func writeFindings(writer io.Writer, findings []inventory.Finding) error {
	output := newTableWriter(writer)
	if _, err := fmt.Fprintln(output, "FINDINGS"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(output, "KIND\tFINGERPRINT\tNAMES\tDETAIL"); err != nil {
		return err
	}
	notChecked := map[string]int{}
	order := []string{}
	for _, finding := range findings {
		if finding.Kind == inventory.KindNotChecked {
			seen := map[string]bool{}
			for _, reason := range notCheckedReasons(finding.Detail) {
				if seen[reason] {
					continue
				}
				seen[reason] = true
				if notChecked[reason] == 0 {
					order = append(order, reason)
				}
				notChecked[reason]++
			}
			continue
		}
		if _, err := fmt.Fprintf(output, "%s\t%s\t%s\t%s\n",
			sanitizeCell(finding.Kind),
			sanitizeCell(displayFingerprint(finding.Fingerprint)),
			sanitizeCell(displayNames(finding.Names)),
			sanitizeCell(finding.Detail),
		); err != nil {
			return err
		}
	}
	// One row per reason keeps a partial scan visible without burying the
	// other findings; the per-certificate list stays in JSON and CSV.
	for _, reason := range order {
		if _, err := fmt.Fprintf(output, "not_checked\t-\t-\t%s\n",
			sanitizeCell(fmt.Sprintf("%d certificate(s): %s; full list: --format json or --format csv", notChecked[reason], reason)),
		); err != nil {
			return err
		}
	}
	return output.Flush()
}

// notCheckedReasons extracts the reasons from a not_checked detail as written
// by inventory.classify: either a fixed sentence or a list of "name (state)"
// entries.
func notCheckedReasons(detail string) []string {
	const prefix = "not verified as absent: "
	if !strings.HasPrefix(detail, prefix) {
		return []string{detail}
	}
	list := strings.TrimPrefix(detail, prefix)
	if !strings.HasSuffix(list, ")") {
		return []string{detail}
	}
	reasons := []string{}
	for _, entry := range strings.Split(strings.TrimSuffix(list, ")"), "), ") {
		if open := strings.LastIndex(entry, " ("); open >= 0 {
			entry = entry[open+2:]
		}
		reasons = append(reasons, entry)
	}
	return reasons
}

// writeRisks prints the renewal risks as a summary at the end of the table. The
// section is omitted when no certificate has a risk.
func writeRisks(writer io.Writer, certificates []inventory.Certificate) error {
	output := newTableWriter(writer)
	rows := 0
	for _, certificate := range certificates {
		for _, risk := range certificate.Renewal.Risks {
			if rows == 0 {
				if _, err := fmt.Fprintln(output, "RISKS"); err != nil {
					return err
				}
				if _, err := fmt.Fprintln(output, "KIND\tFINGERPRINT\tNAMES\tEFFECTIVE\tDETAIL"); err != nil {
					return err
				}
			}
			rows++
			if _, err := fmt.Fprintf(output, "%s\t%s\t%s\t%s\t%s\n",
				sanitizeCell(risk.Kind),
				sanitizeCell(displayFingerprint(certificate.Fingerprint)),
				sanitizeCell(displayNames(certificate.Names)),
				sanitizeCell(displayEffective(risk.Effective)),
				sanitizeCell(risk.Detail),
			); err != nil {
				return err
			}
		}
	}
	if rows == 0 {
		return nil
	}
	return output.Flush()
}

// groupedRow is one certificate plus an optional group header line.
type groupedRow struct {
	header      string
	certificate inventory.Certificate
}

// groupedCertificates orders the rows for the requested grouping. Group keys are
// sorted and the certificate order inside a group is preserved, so the output
// stays deterministic. GroupNone leaves the order untouched.
func groupedCertificates(certificates []inventory.Certificate, groupBy string) []groupedRow {
	if groupBy == GroupNone || groupBy == "" {
		rows := make([]groupedRow, 0, len(certificates))
		for _, certificate := range certificates {
			rows = append(rows, groupedRow{certificate: certificate})
		}
		return rows
	}
	groups := map[string][]inventory.Certificate{}
	order := []string{}
	for _, certificate := range certificates {
		key := groupKey(certificate, groupBy)
		if _, ok := groups[key]; !ok {
			order = append(order, key)
		}
		groups[key] = append(groups[key], certificate)
	}
	sort.Strings(order)
	rows := make([]groupedRow, 0, len(certificates))
	for _, key := range order {
		label := "GROUP " + groupBy + ": " + key
		for index, certificate := range groups[key] {
			row := groupedRow{certificate: certificate}
			if index == 0 {
				row.header = label
			}
			rows = append(rows, row)
		}
	}
	return rows
}

func groupKey(certificate inventory.Certificate, groupBy string) string {
	if groupBy == GroupOwner {
		if len(certificate.Owners) == 0 {
			return "(unowned)"
		}
		return certificate.Owners[0].Value
	}
	if len(certificate.Names) == 0 {
		return "-"
	}
	return certificate.Names[0]
}

func displayEffective(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

// writeRenewalLine prints a one-line renewal summary immediately before the
// coverage line, so a first-time user sees the result without reading every
// row. Each certificate in the document is counted once, in every grouping.
func writeRenewalLine(writer io.Writer, certificates []inventory.Certificate) error {
	var automatic, manual, unknown int
	for _, certificate := range certificates {
		switch certificate.Renewal.Mode {
		case renewal.ModeAutomatic:
			automatic++
		case renewal.ModeManual:
			manual++
		default:
			unknown++
		}
	}
	_, err := fmt.Fprintf(writer, "RENEWAL certificates=%d automatic=%d manual=%d unknown=%d\n",
		len(certificates), automatic, manual, unknown)
	return err
}

// writeCoverageLine always prints a one-line coverage summary after the table,
// so a partial scan never looks clean.
func writeCoverageLine(writer io.Writer, coverage inventory.Coverage) error {
	sources := make([]string, 0, len(coverage.Sources))
	for _, source := range coverage.Sources {
		sources = append(sources, source.Name+":"+source.Status)
	}
	_, err := fmt.Fprintf(writer,
		"COVERAGE requested=%d probed=%d failed=%d not_checked=%d ratio=%.2f%% sources=%s\n",
		coverage.TargetsRequested, coverage.TargetsProbed, coverage.TargetsFailed,
		coverage.NamesNotChecked, coverage.Ratio*100, sanitizeCell(strings.Join(sources, ",")),
	)
	return err
}

// abbrevColumns caps an abbreviated identifier at 12 characters plus the
// ellipsis, so the table fits a normal terminal. JSON keeps the full values;
// CSV keeps them up to its cell cap and formula guard.
const abbrevColumns = 13

func displayFingerprint(value string) string {
	if value == "" {
		return "-"
	}
	return capRunes(value, abbrevColumns)
}

// displayIssuer shows the issuer's common name instead of the full
// distinguished name. A value without a CN keeps its full text. It splits
// only on the unescaped ',' and '+' separators pkix.Name.String emits, so
// an escaped separator or a '/' or ';' inside a value stays part of it.
func displayIssuer(value string) string {
	var fields []string
	start := 0
	for i := 0; i < len(value); i++ {
		if value[i] == '\\' {
			i++
			continue
		}
		if value[i] == ',' || value[i] == '+' {
			fields = append(fields, value[start:i])
			start = i + 1
		}
	}
	fields = append(fields, value[start:])
	for _, field := range fields {
		field = strings.TrimSpace(field)
		if len(field) > 3 && strings.EqualFold(field[:3], "CN=") {
			return unescapeDN(field[3:])
		}
	}
	return value
}

// unescapeDN turns the backslash escapes pkix.Name.String writes back into
// the characters they stand for.
func unescapeDN(value string) string {
	if !strings.Contains(value, `\`) {
		return value
	}
	var out strings.Builder
	out.Grow(len(value))
	for i := 0; i < len(value); i++ {
		if value[i] == '\\' && i+1 < len(value) {
			i++
		}
		out.WriteByte(value[i])
	}
	return out.String()
}

func displayOwners(owners []owner.Owner) string {
	if len(owners) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(owners))
	for _, entry := range owners {
		parts = append(parts, entry.Value+" ("+string(entry.Source)+")")
	}
	return strings.Join(parts, ", ")
}

func publicText(value *bool) string {
	switch {
	case value == nil:
		return "unknown"
	case *value:
		return "yes"
	default:
		return "no"
	}
}

func displayObservations(observations []inventory.Observation) string {
	if len(observations) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(observations))
	for _, observation := range observations {
		parts = append(parts, observation.Source)
	}
	return strings.Join(parts, ", ")
}
