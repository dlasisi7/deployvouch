package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	tfjson "github.com/hashicorp/terraform-json"

	"github.com/dlasisi7/deployvouch/internal/gate"
)

type k8sInput struct {
	manifests, previous multi
	live, namespace     string
	context             string
	serverSide          bool
	fieldManager        string
}

// readObjects reads every manifest named: files, directories of .yaml, .yml and .json files, or
// "-" for standard input.
func readObjects(paths []string) ([]map[string]interface{}, error) {
	var out []map[string]interface{}
	for _, p := range paths {
		var files []string
		if p == "-" {
			files = []string{p}
		} else if st, err := os.Stat(p); err != nil {
			return nil, err
		} else if st.IsDir() {
			entries, err := os.ReadDir(p)
			if err != nil {
				return nil, err
			}
			for _, e := range entries {
				// Kustomize and Helm keep their own files next to the manifests.
				switch strings.ToLower(e.Name()) {
				case "kustomization.yaml", "kustomization.yml", "chart.yaml", "values.yaml", "values.yml":
					continue
				}
				if ext := strings.ToLower(filepath.Ext(e.Name())); !e.IsDir() && (ext == ".yaml" || ext == ".yml" || ext == ".json") {
					files = append(files, filepath.Join(p, e.Name()))
				}
			}
			if len(files) == 0 {
				return nil, fmt.Errorf("%s has no .yaml, .yml or .json files", p)
			}
		} else {
			files = []string{p}
		}
		sort.Strings(files)
		for _, f := range files {
			var raw []byte
			var err error
			if f == "-" {
				raw, err = io.ReadAll(os.Stdin)
			} else {
				raw, err = os.ReadFile(f)
			}
			if err != nil {
				return nil, err
			}
			objs, err := gate.ParseManifests(f, raw)
			if err != nil {
				return nil, err
			}
			out = append(out, objs...)
		}
	}
	return out, nil
}

func (in k8sInput) kubectl(args ...string) ([]byte, error) {
	if in.context != "" {
		args = append([]string{"--context", in.context}, args...)
	}
	var stderr bytes.Buffer
	cmd := exec.Command("kubectl", args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("kubectl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// k8sPlan never judges without the cluster's state: every object would look new.
func k8sPlan(in k8sInput) (*tfjson.Plan, string, error) {
	stdin := 0
	for _, p := range append(append(append([]string{}, in.manifests...), in.previous...), in.live) {
		if p == "-" {
			stdin++
		}
	}
	if stdin > 1 {
		return nil, "", errors.New("standard input (-) can be read only once; save the others to files")
	}
	manifests, err := readObjects(in.manifests)
	if err != nil {
		return nil, "", err
	}
	if len(manifests) == 0 {
		return nil, "", errors.New("the manifests hold no Kubernetes objects")
	}
	previous, err := readObjects(in.previous)
	if err != nil {
		return nil, "", err
	}
	if (in.serverSide || in.fieldManager != "") && (in.live != "" || len(in.previous) > 0) {
		return nil, "", errors.New("--server-side and --field-manager shape the cluster's dry run, which --live and --previous don't use")
	}
	if len(in.previous) > 0 && len(previous) == 0 {
		return nil, "", errors.New("--previous holds no Kubernetes objects")
	}
	namespace := in.namespace
	var live, applied []map[string]interface{}
	if in.live != "" {
		if live, err = readObjects([]string{in.live}); err != nil {
			return nil, "", err
		}
		if live == nil {
			live = []map[string]interface{}{}
		}
		if namespace == "" {
			namespace = gate.InferNamespace(live)
		}
	} else {
		if namespace == "" {
			if out, err := in.kubectl("config", "view", "--minify", "-o", "jsonpath={..namespace}"); err == nil {
				namespace = strings.TrimSpace(string(out))
			} else if sa, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace"); err == nil {
				// Inside a cluster with no kubeconfig, kubectl uses the pod's service account.
				namespace = strings.TrimSpace(string(sa))
			}
		}
		if namespace == "" {
			namespace = "default"
		}
		all := append(append([]map[string]interface{}{}, manifests...), previous...)
		if live, err = withCRDs(all, func(skip map[string]bool) ([]map[string]interface{}, error) {
			return in.objects(namespace, all, skip, "get", "--ignore-not-found")
		}); err != nil {
			return nil, "", fmt.Errorf("could not read the cluster's current state (or pass --live): %w", err)
		}
		// Helm merges against the last release, which --previous gives; kubectl apply is asked of the cluster.
		if len(previous) == 0 && len(live) > 0 {
			args := []string{"apply", "--dry-run=server"}
			if in.serverSide {
				args = append(args, "--server-side", "--force-conflicts")
			}
			if in.fieldManager != "" {
				args = append(args, "--field-manager", in.fieldManager)
			}
			applied, err = withCRDs(manifests, func(skip map[string]bool) ([]map[string]interface{}, error) {
				return in.objects(namespace, manifests, skip, args...)
			})
			if err != nil {
				// One object the server won't dry-run, such as one in a namespace the same YAML creates,
				// shouldn't cost the others theirs.
				applied = nil
				refused := 0
				for _, o := range manifests {
					got, oerr := in.objects(namespace, []map[string]interface{}{o}, nil, args...)
					if oerr != nil {
						refused++
						continue
					}
					applied = append(applied, got...)
				}
				if refused > 0 {
					fmt.Fprintf(os.Stderr, "deployvouch: warning: the cluster refused a dry run for %d object(s) (%v), so those are worked out here instead.\n", refused, err)
				}
			}
		}
	}
	if namespace == "" {
		namespace = "default"
	}
	p, sha, stats, err := gate.ManifestChanges(gate.ManifestInput{Manifests: manifests, Live: live, Previous: previous, Applied: applied,
		Namespace: namespace, ServerSide: in.serverSide, FieldManager: in.fieldManager})
	if err != nil {
		return nil, "", err
	}
	if stats.Matched == 0 {
		fmt.Fprintf(os.Stderr, "deployvouch: warning: none of these objects is running in namespace %s yet, so every one is judged as new. If this is not a first deploy, check --namespace and --context.\n", namespace)
	}
	if stats.Unseen > 0 {
		hint := "For Helm, pass --previous (helm get manifest); for server-side apply, pass --server-side."
		switch {
		case in.live != "":
			hint = "Run without --live so the gate can ask the cluster, which can see them."
		case in.serverSide:
			hint = "Another tool also applies these objects; pass the --field-manager your deploy applies as."
		}
		fmt.Fprintf(os.Stderr, "deployvouch: warning: %d object(s) have no record of how they were last applied, so a setting removed from them can't be seen. %s\n", stats.Unseen, hint)
	}
	return p, sha, nil
}

// withCRDs runs fetch, and again without the kinds the manifests' own CRDs define when the
// cluster doesn't know them yet, as on a first install.
func withCRDs(objs []map[string]interface{}, fetch func(skip map[string]bool) ([]map[string]interface{}, error)) ([]map[string]interface{}, error) {
	crdKinds := map[string]bool{}
	for _, o := range objs {
		if o["kind"] == "CustomResourceDefinition" {
			spec, _ := o["spec"].(map[string]interface{})
			if names, _ := spec["names"].(map[string]interface{}); names != nil {
				crdKinds[fmt.Sprint(names["kind"])] = true
			}
		}
	}
	got, err := fetch(nil)
	if err != nil && len(crdKinds) > 0 && (strings.Contains(err.Error(), "no matches for kind") || strings.Contains(err.Error(), "doesn't have a resource type")) {
		got, err = fetch(crdKinds)
	}
	return got, err
}

// objects runs kubectl on the named objects, each with its namespace filled in, and reads the
// objects it prints.
func (in k8sInput) objects(namespace string, objs []map[string]interface{}, skip map[string]bool, args ...string) ([]map[string]interface{}, error) {
	var named []interface{}
	for _, o := range objs {
		meta, _ := o["metadata"].(map[string]interface{})
		if meta == nil || meta["name"] == nil || meta["name"] == "" || skip[fmt.Sprint(o["kind"])] {
			continue
		}
		if meta["namespace"] == nil || meta["namespace"] == "" {
			c := map[string]interface{}{}
			for k, v := range o {
				c[k] = v
			}
			m := map[string]interface{}{}
			for k, v := range meta {
				m[k] = v
			}
			m["namespace"] = namespace
			c["metadata"] = m
			o = c
		}
		named = append(named, o)
	}
	got := []map[string]interface{}{}
	if len(named) == 0 {
		return got, nil
	}
	f, err := os.CreateTemp("", "deployvouch-objects-*.json")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(map[string]interface{}{"apiVersion": "v1", "kind": "List", "items": named})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	out, err := in.kubectl(append(args, "-f", f.Name(), "-o", "json")...)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return got, nil
	}
	objsOut, err := gate.ParseManifests("the cluster's answer", out)
	if err != nil {
		return nil, err
	}
	return append(got, objsOut...), nil
}
