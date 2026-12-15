package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dlasisi7/deployvouch/internal/contract"
	"github.com/dlasisi7/deployvouch/internal/verify"
)

const apiGuide = `Check an API before opening a pull request

1. Try the built-in checkout example
   dv demo api
   Both versions return 200. Spot a price that became text and a lost discount.
   You need no server or cloud account.
   Export a copy of the samples and commands in a fresh folder with
   dv demo api --out api-example

2. Compare your own JSON files
   dv diff before.json after.json
   dv diff --pin /total before.json after.json
   Put a known-good response first. New fields and changing values are allowed.
   Pin /total to require the same amount. Use /order/total for a nested field.

3. Save a check for your project
   dv capture --out api.yaml http://localhost:3000/checkout
   dv doctor --checks api.yaml
   dv verify --checks api.yaml
   Substitute your GET endpoint. Capture it once when it works, then run verify
   again after editing your code. Capture also accepts a JSON file path.

4. Share the result
   dv diff --format markdown --pin /total before.json after.json
   Copy the summary into a pull request. Review field names before sharing.
   Use --format json for a script or a coding agent.

For dv diff, 0 means the sample matched, 4 means a mismatch, and 1 means
the inputs could not be checked. A match covers only the rules you tested.
`

func response(source string) ([]byte, int, error) {
	if source == "-" {
		b, err := contract.Read(os.Stdin)
		return b, 0, err
	}
	if strings.Contains(source, "://") {
		if !contract.ValidURL(source) {
			return nil, 0, errors.New("use an HTTP(S) endpoint without credentials or a fragment")
		}
		client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, err := http.NewRequest(http.MethodGet, source, nil)
		if err != nil {
			return nil, 0, errors.New("invalid GET request")
		}
		req.Header.Set("Accept", "application/json")
		res, err := client.Do(req)
		if err != nil {
			return nil, 0, errors.New("GET failed. Check the endpoint and its five-second timeout")
		}
		defer res.Body.Close()
		if res.StatusCode < 200 || res.StatusCode >= 300 {
			return nil, res.StatusCode, nil
		}
		b, err := contract.Read(res.Body)
		return b, res.StatusCode, err
	}
	info, err := os.Stat(source)
	if err != nil {
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		return nil, 0, errors.New("expected a JSON file, HTTP(S) endpoint or - for stdin")
	}
	file, err := os.Open(source)
	if err != nil {
		return nil, 0, err
	}
	defer file.Close()
	b, err := contract.Read(file)
	return b, 0, err
}

func cmdAPI(name string, args []string, stdout io.Writer) int {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	capture := name == "capture"
	var pins multi
	var path, format string
	want := 2
	usageText := "dv diff [--pin /field] [--format text|json|markdown] BEFORE AFTER"
	if capture {
		want = 1
		usageText = "dv capture [--pin /field] [--out checks.yaml] SOURCE"
		f.StringVar(&path, "out", "deployvouch.checks.yaml", "create a checks file without overwriting (- for stdout)")
	} else {
		f.StringVar(&format, "format", "text", "text, json or markdown")
	}
	f.Usage = func() {
		fmt.Fprintln(f.Output(), usageText)
		fmt.Fprintln(f.Output(), "Supply JSON files or HTTP(S) GET endpoints. diff also reads one input from stdin with -.")
		f.PrintDefaults()
		if capture {
			fmt.Fprintln(f.Output(), "Example: dv capture --out api.yaml http://localhost:3000/checkout")
			fmt.Fprintln(f.Output(), "After editing your code, run dv verify --checks api.yaml")
		} else {
			fmt.Fprintln(f.Output(), "Example: dv diff --pin /total before.json after.json")
		}
		fmt.Fprintln(f.Output(), "For a walkthrough, run dv help api")
	}
	f.Var(&pins, "pin", "also check a scalar value by JSON Pointer, e.g. /order/total (repeatable)")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}
	if f.NArg() != want || (!capture && format != "json" && format != "text" && format != "markdown") {
		return fail(errors.New(usageText))
	}
	source := f.Arg(0)
	if capture && (path == "" || source == "-" || (strings.Contains(source, "://") && strings.Contains(source, "?"))) {
		return fail(errors.New("capture needs a reusable file path or URL without a query, and a nonempty --out target"))
	}
	if !capture && source == "-" && f.Arg(1) == "-" {
		return fail(errors.New("only one input can read stdin"))
	}
	raw, status, err := response(source)
	if err != nil {
		return fail(fmt.Errorf("baseline: %w", err))
	}
	if status != 0 && (status < 200 || status >= 300) {
		return fail(fmt.Errorf("baseline returned HTTP %d. Capture a known-good response", status))
	}
	rule, _, err := contract.Learn(raw, pins)
	if err != nil {
		return fail(fmt.Errorf("baseline: %w", err))
	}
	if capture {
		config, err := contract.Config(rule, source, status)
		if err != nil {
			return fail(err)
		}
		if path == "-" {
			if _, err := stdout.Write(config); err != nil {
				return fail(err)
			}
			return exitOK
		}
		fd, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if errors.Is(err, os.ErrExist) {
			return fail(errors.New("the checks file exists. Review it or choose a new path with --out"))
		}
		if err != nil {
			return fail(err)
		}
		_, err = fd.Write(config)
		if cerr := fd.Close(); err != nil || cerr != nil {
			return fail(errors.Join(err, cerr))
		}
		fmt.Fprintf(stdout, "Saved %s. Review field names and the target before sharing.\n", path)
		if path == "deployvouch.checks.yaml" {
			fmt.Fprintln(stdout, "After your change, run dv verify")
		} else {
			fmt.Fprintf(stdout, "After your change, run dv verify --checks %q\n", path)
		}
		return exitOK
	}
	after, observed, err := response(f.Arg(1))
	if err != nil {
		return fail(fmt.Errorf("candidate: %w", err))
	}
	var out contract.Report
	if observed != 0 && (observed < 200 || observed >= 300 || (status != 0 && observed != status)) {
		wantStatus := "HTTP 2xx"
		if status != 0 {
			wantStatus = fmt.Sprintf("HTTP %d", status)
		}
		out.Changes = []contract.Change{{Reason: "status", Expected: wantStatus, Observed: fmt.Sprintf("HTTP %d", observed)}}
	} else {
		out, err = rule.Compare(after)
		if err != nil {
			return fail(fmt.Errorf("candidate: %w", err))
		}
	}
	if format == "json" {
		err = json.NewEncoder(stdout).Encode(out)
	} else if format == "markdown" {
		_, err = io.WriteString(stdout, out.Markdown())
	} else if out.Passed {
		_, err = fmt.Fprintln(stdout, "PASS", out.String())
	} else {
		fmt.Fprintln(stdout, "FAIL · Response contract changed")
		locations := out.Locations(after)
		for i, change := range out.Changes {
			where := ""
			if line := locations[i].Line; line > 0 {
				where = fmt.Sprintf(" (line %d)", line)
				if change.Reason == "missing" {
					where = fmt.Sprintf(" (parent on line %d)", line)
				}
			}
			fmt.Fprintln(stdout, "  -", change.String()+where)
		}
		if out.Truncated {
			fmt.Fprintln(stdout, "  More differences omitted.")
		}
		_, err = fmt.Fprintln(stdout, "Review these paths with the client that consumes them.")
	}
	if err != nil {
		return fail(err)
	}
	if !out.Passed {
		return exitSilentFailed
	}
	return exitOK
}

// Exercise a real loopback GET and the same verifier used by dv verify.
func demoAPI(out io.Writer) error {
	const good = `{"order":"demo-1","total":90,"items":[{"price":100}]}`
	var fixed atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if fixed.Load() {
			fmt.Fprint(w, `{"order":"demo-2","total":90,"items":[{"price":100}],"discount":10}`)
			return
		}
		fmt.Fprint(w, `{"order":"demo-2","total":100,"items":[{"price":"100"}]}`)
	}))
	defer server.Close()
	rule, _, err := contract.Learn([]byte(good), []string{"/total"})
	if err != nil {
		return err
	}
	spec := verify.Spec{Checks: []verify.Check{{Name: "Checkout", HTTP: &verify.HTTPCheck{URL: server.URL, Contract: rule}}}}
	fmt.Fprintln(out, "Checkout · both versions return HTTP 200. A 10% discount on 100 should give 90.")
	for _, want := range []bool{false, true} {
		fixed.Store(want)
		rep := verify.Run(spec, time.Now())
		detail := rep.Checks[0].Detail
		if rep.Passed != want || (!want && (!strings.Contains(detail, "/items/0/price") || !strings.Contains(detail, "/total"))) {
			return fmt.Errorf("checkout demo failed: %s", detail)
		}
		if !want {
			fmt.Fprintln(out, "Caught two problems ·", detail)
		} else {
			fmt.Fprintln(out, "Fixed the price type and discount ·", detail)
		}
	}
	fmt.Fprintln(out, "Try your own files with dv diff --pin /total before.json after.json")
	fmt.Fprintln(out, "Run dv help api to check a local endpoint or share a PR summary.")
	return nil
}
