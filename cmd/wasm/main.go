//go:build js && wasm

// Command wasm runs the gate in the browser for the website playground, so a pasted plan never leaves the page.
package main

import (
	"encoding/json"
	"fmt"
	"syscall/js"

	"github.com/dlasisi7/deployvouch/internal/gate"
)

func main() {
	js.Global().Set("deployvouchGate", js.FuncOf(func(_ js.Value, args []js.Value) (ret any) {
		out := map[string]any{}
		// A panic would stop the Go runtime for the rest of the page, so turn it into an error.
		defer func() {
			if r := recover(); r != nil {
				ret = marshal(map[string]any{"error": fmt.Sprintf("could not read this plan: %v", r)})
			}
		}()
		if len(args) == 0 || args[0].Type() != js.TypeString {
			out["error"] = "paste a JSON plan"
			return marshal(out)
		}
		pol := gate.DefaultPolicy()
		if len(args) > 1 && args[1].Type() == js.TypeString && args[1].String() != "" {
			p, err := gate.ParsePolicy("deployvouch.yaml", []byte(args[1].String()))
			if err != nil {
				out["error"] = err.Error()
				return marshal(out)
			}
			pol = p
		}
		plan, sha, err := gate.ParsePlan("your plan", []byte(args[0].String()))
		if err != nil {
			out["error"] = err.Error()
			return marshal(out)
		}
		res := gate.Evaluate(plan, sha, pol, gate.Approval{})
		out["result"], out["markdown"], out["text"] = res, gate.Markdown(res), gate.Text(res)
		return marshal(out)
	}))
	select {}
}

func marshal(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
