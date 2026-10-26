//go:build js && wasm

// Command wasm runs the gate in the browser for the website playground, so a pasted plan never leaves the page.
package main

import (
	"encoding/json"
	"syscall/js"

	"github.com/dlasisi7/shipwitness/internal/gate"
)

func main() {
	js.Global().Set("shipwitnessGate", js.FuncOf(func(_ js.Value, args []js.Value) any {
		out := map[string]any{}
		pol := gate.DefaultPolicy()
		if len(args) > 1 && args[1].String() != "" {
			p, err := gate.ParsePolicy("shipwitness.yaml", []byte(args[1].String()))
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
