// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	fipsacvp "github.com/arrowv14342492abdoul-ship-it/syzygy-fips-acvp-go"
)

func main() {
	format := flag.String("format", "json", "output format: json | sarif")
	skipSlh := flag.Bool("skip-slhdsa", false, "skip slow FIPS 205 SLH-DSA-SHAKE-256s KAT (runs FIPS 203 + 204 only)")
	flag.Parse()

	report := fipsacvp.RunFullACVPSuite(fipsacvp.SuiteOptions{IncludeSLHDSA: !*skipSlh})

	var out any = report
	if *format == "sarif" {
		out = fipsacvp.BuildSarif210(report)
	} else if *format != "json" {
		fmt.Fprintf(os.Stderr, "unsupported --format %q (expected json|sarif)\n", *format)
		os.Exit(1)
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintf(os.Stderr, "encode error: %v\n", err)
		os.Exit(1)
	}
	if !report.Passed {
		os.Exit(2)
	}
}
