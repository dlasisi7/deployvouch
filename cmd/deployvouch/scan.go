package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/dlasisi7/deployvouch/internal/gate"
	"github.com/dlasisi7/deployvouch/internal/receipt"
)

type scanFunc func(string) ([]gate.ScanReport, error)

func cmdScan(args []string, stdout io.Writer, scan scanFunc) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	format := fs.String("format", "text", "text or json")
	dir := fs.String("receipts", "-", "optional directory for a local configuration scan receipt")
	if err := fs.Parse(args); err != nil {
		return flagExit(err)
	}
	if fs.NArg() != 1 || (*format != "text" && *format != "json") {
		return fail(errors.New("use dv scan [--format text|json] DIR"))
	}
	key, err := signingKey()
	if err != nil {
		return fail(err)
	}
	if *dir == "" {
		return fail(errors.New("choose a receipt directory or use -"))
	}
	reports, err := scan(fs.Arg(0))
	if err != nil {
		return fail(err)
	}
	outcome, code := gate.Allow, exitOK
	var subjects []receipt.Subject
	for _, r := range reports {
		subjects = append(subjects, receipt.Subject{Name: "scan:" + r.Tool, Digest: map[string]string{"sha256": r.Digest()}})
		for _, f := range r.Findings {
			if f.Severity == gate.Deny {
				outcome, code = gate.Denied, exitDenied
			}
			if f.Severity == gate.Review && code == exitOK {
				outcome, code = gate.NeedsReview, exitNeedsReview
			}
		}
	}
	result := struct {
		Decision gate.Decision     `json:"decision"`
		Reports  []gate.ScanReport `json:"reports"`
	}{outcome, reports}
	if *format == "json" {
		if err := json.NewEncoder(stdout).Encode(result); err != nil {
			return fail(err)
		}
	} else {
		for _, r := range reports {
			fmt.Fprintf(stdout, "%s %s · %d checks · %d findings\n", r.Tool, r.Version, r.Checks, len(r.Findings))
			for _, f := range r.Findings {
				fmt.Fprintf(stdout, "  [%s] %s  %s  %s\n", f.Severity, f.Rule, f.Address, f.Message)
			}
		}
		fmt.Fprintln(stdout, "Decision:", outcome)
	}
	if _, err := writeReceipt(*dir, key, "scan", string(outcome), result, subjects...); err != nil {
		return fail(err)
	}
	return code
}
