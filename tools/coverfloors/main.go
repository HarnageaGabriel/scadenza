// Command coverfloors enforces package coverage floors from a coverage profile.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
)

const defaultFloor = 70

var floors = []struct {
	suffix string
	floor  int
}{
	{suffix: "internal/renewal", floor: 85},
	{suffix: "internal/azurekv", floor: 80},
}

type count struct {
	total   int
	covered int
}

func main() {
	profile := flag.String("profile", "coverage.out", "coverage profile to check")
	flag.Parse()
	if err := run(*profile, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(profile string, out io.Writer) error {
	file, err := os.Open(profile) //nolint:gosec // profile is a CLI-supplied path
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return check(file, out)
}

func check(r io.Reader, out io.Writer) error {
	totals, err := parse(r)
	if err != nil {
		return err
	}
	if len(totals) == 0 {
		return errors.New("empty coverage profile")
	}
	packages := make([]string, 0, len(totals))
	for pkg := range totals {
		packages = append(packages, pkg)
	}
	sort.Strings(packages)
	var failures []string
	for _, pkg := range packages {
		total := totals[pkg]
		floor := floorFor(pkg)
		percent := 100.0
		if total.total > 0 {
			percent = 100 * float64(total.covered) / float64(total.total)
		}
		if _, err := fmt.Fprintf(out, "%s: %.1f%% (floor %d%%)\n", pkg, percent, floor); err != nil {
			return err
		}
		if total.total > 0 && 100*total.covered < floor*total.total {
			failures = append(failures, fmt.Sprintf("%s (%.1f%% < %d%%)", pkg, percent, floor))
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("coverage below floor: %s", strings.Join(failures, ", "))
	}
	return nil
}

func parse(r io.Reader) (map[string]count, error) {
	totals := make(map[string]count)
	scanner := bufio.NewScanner(r)
	for first := true; scanner.Scan(); first = false {
		if first {
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) != 3 {
			return nil, fmt.Errorf("invalid coverage line: %q", scanner.Text())
		}
		statements, err := strconv.Atoi(fields[1])
		if err != nil {
			return nil, fmt.Errorf("invalid statement count %q: %w", fields[1], err)
		}
		hits, err := strconv.Atoi(fields[2])
		if err != nil {
			return nil, fmt.Errorf("invalid hit count %q: %w", fields[2], err)
		}
		pkg := fields[0]
		if idx := strings.LastIndex(pkg, "/"); idx >= 0 {
			pkg = pkg[:idx]
		}
		current := totals[pkg]
		current.total += statements
		if hits > 0 {
			current.covered += statements
		}
		totals[pkg] = current
	}
	return totals, scanner.Err()
}

func floorFor(pkg string) int {
	for _, entry := range floors {
		if strings.HasSuffix(pkg, entry.suffix) {
			return entry.floor
		}
	}
	return defaultFloor
}
