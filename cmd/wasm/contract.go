//go:build js && wasm

package main

import (
	"encoding/json"
	"syscall/js"

	"github.com/dlasisi7/deployvouch/internal/contract"
)

// Pass raw strings to Go. Parsing in JS first would discard duplicate fields
// and round integers above 2^53 before the CLI and browser could compare them.
func compareAPI(_ js.Value, args []js.Value) (ret any) {
	defer func() {
		if recover() != nil {
			ret = marshal(map[string]any{"error": "Could not compare these responses."})
		}
	}()
	if len(args) != 3 {
		return marshal(map[string]any{"error": "Supply a baseline, candidate and pins."})
	}
	var pins []string
	if err := json.Unmarshal([]byte(args[2].String()), &pins); err != nil {
		return marshal(map[string]any{"error": "Invalid pin selection."})
	}
	r, paths, err := contract.Learn([]byte(args[0].String()), pins)
	out := map[string]any{"paths": paths}
	if err != nil {
		out["error"] = "Baseline — " + err.Error()
		return marshal(out)
	}
	config, err := contract.Config(r, "", 200)
	if err != nil {
		out["error"] = err.Error()
		return marshal(out)
	}
	out["config"] = string(config)
	candidate := args[1].String()
	if candidate == "" {
		return marshal(out)
	}
	raw := []byte(candidate)
	report, err := r.Compare(raw)
	if err != nil {
		out["error"] = "Candidate — " + err.Error()
		return marshal(out)
	}
	out["report"] = report
	if !report.Passed {
		out["locations"] = report.Locations(raw)
	}
	out["markdown"] = report.Markdown()
	return marshal(out)
}
