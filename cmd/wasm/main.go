//go:build js && wasm

// Command wasm runs the gate in the browser for the website playground, so a pasted plan never leaves the page.
package main

import (
	"encoding/json"
	"fmt"
	"syscall/js"

	"github.com/dlasisi7/deployvouch/docs"
	"github.com/dlasisi7/deployvouch/internal/gate"
)

func main() {
	js.Global().Set("deployvouchHelp", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) != 1 || args[0].Type() != js.TypeString {
			return ""
		}
		topic, _ := docs.Topic(args[0].String())
		return topic
	}))
	js.Global().Set("deployvouchAPI", js.FuncOf(compareAPI))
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
	// deployvouchK8sGate judges Kubernetes manifests against what is running now, which the
	// visitor pastes from kubectl get -o yaml. Without it every object is judged as new.
	js.Global().Set("deployvouchK8sGate", js.FuncOf(func(_ js.Value, args []js.Value) (ret any) {
		defer func() {
			if r := recover(); r != nil {
				ret = marshal(map[string]any{"error": fmt.Sprintf("could not read these manifests: %v", r)})
			}
		}()
		arg := func(i int) string {
			if len(args) > i && args[i].Type() == js.TypeString {
				return args[i].String()
			}
			return ""
		}
		out := map[string]any{}
		manifests, err := gate.ParseManifests("your text", []byte(arg(0)))
		if err == nil && len(manifests) == 0 {
			err = fmt.Errorf("your text holds no Kubernetes objects")
		}
		if err != nil {
			out["error"] = err.Error()
			return marshal(out)
		}
		live, err := gate.ParseManifests("the second box", []byte(arg(1)))
		if err != nil {
			out["error"] = err.Error()
			return marshal(out)
		}
		if live == nil {
			live = []map[string]any{}
		}
		ns := gate.InferNamespace(live)
		if ns == "" {
			ns = "default"
		}
		plan, sha, stats, err := gate.ManifestChanges(gate.ManifestInput{Manifests: manifests, Live: live, Namespace: ns})
		if err != nil {
			out["error"] = err.Error()
			return marshal(out)
		}
		res := gate.Evaluate(plan, sha, gate.DefaultPolicy(), gate.Approval{})
		out["result"], out["markdown"], out["text"] = res, gate.Markdown(res), gate.Text(res)
		out["unmatched_live"] = len(live) > 0 && stats.Matched == 0
		out["unseen"] = stats.Unseen
		return marshal(out)
	}))
	select {}
}

func marshal(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
