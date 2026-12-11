package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var kubeBins = map[string]bool{"kubectl": true, "helm": true}

// kubectl and Helm flags that take their value as the next word when it is not given with =.
var kubeValued = map[string]bool{"-n": true, "--namespace": true, "--context": true, "--kube-context": true, "--kubeconfig": true,
	"-s": true, "--server": true, "--cluster": true, "--user": true, "--token": true, "-f": true, "--filename": true,
	"-k": true, "--kustomize": true, "-l": true, "--selector": true, "-o": true, "--output": true, "-c": true,
	"--container": true, "--field-manager": true, "--type": true, "-p": true, "--patch": true, "--image": true,
	"--replicas": true, "--for": true, "--timeout": true, "--as": true, "--as-group": true, "--field-selector": true,
	"--values": true, "--set": true, "--set-string": true, "--set-file": true, "--set-json": true, "--version": true,
	"--repo": true, "--description": true, "--post-renderer": true, "--history-max": true, "--max": true, "--prune-allowlist": true}

// Flags that take no value, which may come before the subcommand.
var kubeBool = map[string]bool{"--insecure-skip-tls-verify": true, "--match-server-version": true, "--warnings-as-errors": true,
	"--debug": true, "-A": true, "--all-namespaces": true, "-v": true, "--wait": true, "--watch": true, "-w": true,
	"--show-labels": true, "--overwrite": true, "--all": true, "--ignore-not-found": true, "--now": true, "--force": true,
	"--prune": true, "--server-side": true, "--force-conflicts": true, "--recursive": true, "-R": true, "--atomic": true,
	"--install": true, "--create-namespace": true, "--reuse-values": true, "--reset-values": true, "--skip-tests": true,
	"--include-crds": true, "--cleanup-on-fail": true, "--dependency-update": true, "--keep-history": true, "--no-hooks": true,
	"--validate": true, "--dry-run": true, "--follow": true, "-p": true, "--previous": true, "--wide": true}

// Built-in subcommands whose --dry-run is known to stop the change.
var dryRunnable = map[string]bool{"apply": true, "create": true, "delete": true, "patch": true, "replace": true, "scale": true,
	"set": true, "label": true, "annotate": true, "expose": true, "run": true, "autoscale": true, "drain": true,
	"install": true, "upgrade": true, "uninstall": true, "rollback": true}

// redirect matches a shell redirection, which starts with its operator: >, >>, 2>, &>, <.
var redirect = regexp.MustCompile(`^[0-9&]*[<>]`)

// Flags that send kubectl to a different cluster or identity than the one the gate reads.
var kubeTarget = []string{"-s", "--server", "--cluster", "--user", "--token", "--as", "--as-group", "--as-uid",
	"--kube-apiserver", "--kube-token", "--kube-as-user", "--kube-as-group", "--kube-ca-file", "--certificate-authority",
	"--client-certificate", "--client-key"}

// kubeCall reads one kubectl or helm command: its subcommand, the words after it and its flags.
func kubeCall(seg []string, dir string, before []string) tfCall {
	c := tfCall{bin: seg[0], dir: dir, before: append([]string(nil), before...), kube: true, flags: map[string][]string{}}
	rest := seg[1:]
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		switch {
		case redirect.MatchString(w):
			if strings.HasSuffix(w, ">") || strings.HasSuffix(w, "<") {
				i++
			}
		case w == "--":
			// What follows runs inside a container (kubectl exec, run): it is not read here.
			c.words = append(c.words, rest[i:]...)
			i = len(rest)
		case strings.HasPrefix(w, "-"):
			name, v, has := strings.Cut(w, "=")
			if kubeValued[name] && !has && i+1 < len(rest) {
				v, i = rest[i+1], i+1
			} else if !has && !kubeValued[name] && !kubeBool[name] && !strings.HasPrefix(name, "-v=") {
				// A flag this reader doesn't know may take the next word as its value, so what follows
				// can't be trusted to mean what it seems.
				key := "?unsure-after"
				if c.sub == "" {
					key = "?unsure"
				}
				c.flags[key] = append(c.flags[key], name)
			}
			c.flags[name] = append(c.flags[name], v)
		case c.sub == "":
			c.sub = w
		default:
			c.words = append(c.words, w)
		}
	}
	return c
}

func (c tfCall) flag(names ...string) []string {
	var out []string
	for _, n := range names {
		out = append(out, c.flags[n]...)
	}
	return out
}

func (c tfCall) has(names ...string) bool {
	for _, n := range names {
		if _, ok := c.flags[n]; ok {
			return true
		}
	}
	return false
}

var kubectlReads = map[string]bool{"get": true, "describe": true, "logs": true, "top": true, "explain": true, "version": true,
	"api-resources": true, "api-versions": true, "cluster-info": true, "config": true, "diff": true, "events": true,
	"wait": true, "kustomize": true, "completion": true, "plugin": true, "help": true}

// Subcommands under kubectl auth and config that only read.
var kubectlReadPairs = map[string]bool{"auth can-i": true, "auth whoami": true}

var kubectlChanges = map[string]bool{"create": true, "replace": true, "patch": true, "edit": true, "scale": true, "set": true,
	"label": true, "annotate": true, "rollout": true, "drain": true, "cordon": true, "uncordon": true, "taint": true,
	"exec": true, "run": true, "cp": true, "expose": true, "autoscale": true, "debug": true, "attach": true, "certificate": true,
	"auth": true, "proxy": true, "port-forward": true}

// Kinds whose deletion takes data, or everything inside them, with it.
var heavyKinds = map[string]bool{"namespace": true, "namespaces": true, "ns": true, "persistentvolume": true,
	"persistentvolumes": true, "pv": true, "persistentvolumeclaim": true, "persistentvolumeclaims": true, "pvc": true,
	"customresourcedefinition": true, "customresourcedefinitions": true, "crd": true, "crds": true,
	"statefulset": true, "statefulsets": true, "sts": true, "secret": true, "secrets": true, "all": true}

// kindName spells out the short names kubectl accepts.
func kindName(k string) string {
	k = strings.SplitN(k, ".", 2)[0]
	for _, n := range [][2]string{{"ns", "namespace"}, {"namespace", "namespace"}, {"pv", "persistent volume"},
		{"pvc", "persistent volume claim"}, {"crd", "custom resource definition"}, {"customresourcedefinition", "custom resource definition"},
		{"sts", "StatefulSet"}, {"statefulset", "StatefulSet"}, {"secret", "Secret"}, {"all", "set of objects"},
		{"persistentvolumeclaim", "persistent volume claim"}, {"persistentvolume", "persistent volume"}} {
		if strings.TrimSuffix(k, "s") == n[0] || k == n[0] {
			return n[1]
		}
	}
	return strings.TrimSuffix(k, "s")
}

var heavyManifestKinds = map[string]bool{"Namespace": true, "PersistentVolume": true, "PersistentVolumeClaim": true,
	"CustomResourceDefinition": true, "StatefulSet": true, "Secret": true}

var helmReads = map[string]bool{"list": true, "ls": true, "status": true, "get": true, "history": true, "hist": true,
	"template": true, "lint": true, "show": true, "inspect": true, "search": true, "repo": true, "dependency": true,
	"dep": true, "version": true, "env": true, "pull": true, "fetch": true, "package": true, "verify": true, "diff": true,
	"completion": true, "create": true, "registry": true, "plugin": true, "help": true}

// checkKube decides one kubectl or helm command. Only kubectl apply of named files can be checked,
// because only then is the change written down before it runs.
func checkKube(c tfCall) verdict {
	bin := strings.ToLower(filepath.Base(c.bin))
	if u := c.flag("?unsure"); len(u) > 0 {
		return verdict{"ask", fmt.Sprintf("DeployVouch doesn't know the flag %s, so it can't tell which %s command this runs. A person should confirm it.", u[0], bin)}
	}
	unsure := c.flag("?unsure-after")
	reads := (bin == "helm" && helmReads[c.sub]) || (bin != "helm" && kubectlReads[c.sub]) || c.sub == ""
	if len(unsure) > 0 && !reads {
		return verdict{"ask", fmt.Sprintf("DeployVouch doesn't know the flag %s, so it can't be sure what this %s command does. A person should confirm it.", unsure[0], bin)}
	}
	if dry := c.flag("--dry-run"); len(dry) > 0 && dryRunnable[c.sub] {
		switch dry[len(dry)-1] {
		case "", "client", "server", "true":
			return verdict{}
		}
	}
	if bin == "helm" {
		switch {
		case helmReads[c.sub] || c.sub == "":
			return verdict{}
		case c.sub == "uninstall" || c.sub == "delete" || c.sub == "del" || c.sub == "un":
			return verdict{"deny", "`helm uninstall` deletes every object the release made, volume claims and secrets included, with nothing for DeployVouch to check. A person should run it."}
		case c.sub == "install" || c.sub == "upgrade" || c.sub == "rollback":
			return verdict{"ask", fmt.Sprintf("DeployVouch can't see what `helm %s` changes before it runs. Check it first: `helm template RELEASE CHART -f values.yaml --skip-tests > new.yaml`, `helm get manifest RELEASE > old.yaml`, then `deployvouch gate --manifests new.yaml --previous old.yaml`.", c.sub)}
		}
		return verdict{"ask", fmt.Sprintf("DeployVouch does not know what `helm %s` does, so a person should confirm it.", c.sub)}
	}
	sub := c.sub
	if len(unsure) > 0 {
		return verdict{}
	}
	if sub == "rollout" && len(c.words) > 0 && (c.words[0] == "status" || c.words[0] == "history") {
		return verdict{}
	}
	if len(c.words) > 0 && kubectlReadPairs[sub+" "+c.words[0]] {
		return verdict{}
	}
	if !kubectlReads[sub] && sub != "" && c.has(kubeTarget...) {
		return verdict{"ask", "This sends kubectl to a server or identity set on the command line, which DeployVouch can't compare against. A person should confirm it."}
	}
	switch {
	case kubectlReads[sub] || sub == "":
		return verdict{}
	case sub == "apply":
		return checkKubectlApply(c)
	case sub == "delete":
		if c.has("--all", "-A", "--all-namespaces") {
			return verdict{"deny", "This deletes every object of a kind at once. A person should run it."}
		}
		for _, w := range c.words {
			for _, kind := range strings.Split(strings.ToLower(strings.SplitN(w, "/", 2)[0]), ",") {
				if heavyKinds[strings.SplitN(kind, ".", 2)[0]] {
					return verdict{"deny", fmt.Sprintf("Deleting a %s takes its data, or everything inside it, with it. A person should run it.", kindName(kind))}
				}
			}
		}
		if c.has("-R", "--recursive") {
			return verdict{"deny", "`kubectl delete -R` also deletes what is in subfolders, which DeployVouch doesn't read. A person should run it."}
		}
		if len(c.flag("-k", "--kustomize")) > 0 {
			return verdict{"deny", "This deletes everything a kustomization builds, which DeployVouch can't read first. A person should run it."}
		}
		for _, f := range c.flag("-f", "--filename") {
			objs, err := readObjects([]string{filepath.Join(c.dir, f)})
			if filepath.IsAbs(f) {
				objs, err = readObjects([]string{f})
			}
			if f == "-" || strings.Contains(f, "://") || err != nil || hasSkipped(c.dir, f) {
				return verdict{"deny", "This deletes objects from a file DeployVouch can't read first. A person should run it."}
			}
			for _, o := range objs {
				if kind := fmt.Sprint(o["kind"]); heavyManifestKinds[kind] {
					return verdict{"deny", fmt.Sprintf("%s names a %s; deleting it takes its data, or everything inside it, with it. A person should run it.", f, kind)}
				}
			}
		}
		return verdict{"ask", "`kubectl delete` removes objects from the cluster with nothing for DeployVouch to check, so a person should confirm it."}
	case kubectlChanges[sub]:
		return verdict{"ask", fmt.Sprintf("`kubectl %s` changes the cluster directly, with no YAML for DeployVouch to check, so a person should confirm it. To have it checked, write the change into the YAML and run `kubectl apply -f`.", sub)}
	}
	return verdict{"ask", fmt.Sprintf("DeployVouch does not know what `kubectl %s` does, so a person should confirm it.", sub)}
}

func checkKubectlApply(c tfCall) verdict {
	files, kustomize := c.flag("-f", "--filename"), c.flag("-k", "--kustomize")
	switch {
	case c.has("--prune"):
		return verdict{"ask", "`kubectl apply --prune` also deletes objects that are no longer in the YAML, which DeployVouch can't see from here. A person should confirm it."}
	case c.has("--force"):
		return verdict{"ask", "`kubectl apply --force` deletes and re-creates an object when the update fails, which DeployVouch can't see from here. A person should confirm it."}
	case c.has("-R", "--recursive"):
		return verdict{"ask", "`kubectl apply -R` also reads subfolders, which DeployVouch doesn't. Apply each folder on its own, or a person should confirm it."}
	case len(files)+len(kustomize) == 0:
		return verdict{"ask", "DeployVouch can't tell what this `kubectl apply` reads, so a person should confirm it."}
	}
	for _, f := range append(append([]string{}, files...), kustomize...) {
		if f == "-" || strings.Contains(f, "://") {
			return verdict{"ask", "This applies YAML from standard input or a URL, which DeployVouch can't read first. Save it to a file and apply the file."}
		}
	}
	for _, f := range files {
		if hasSkipped(c.dir, f) {
			return verdict{"ask", f + " holds a values.yaml, Chart.yaml or kustomization.yaml, which kubectl applies but DeployVouch leaves out of a folder. Apply the manifests on their own, or a person should confirm it."}
		}
	}
	c.plan = strings.Join(append(append([]string{}, files...), kustomize...), " ")
	if touchedBeforeFiles(c, append(append([]string{}, files...), kustomize...)) {
		return verdict{"deny", "Run the apply on its own, as a separate command, so the YAML DeployVouch checks is the YAML that is applied."}
	}
	trusted, err := exec.LookPath("kubectl")
	if err != nil {
		return verdict{"ask", "DeployVouch could not find kubectl on its PATH, so it could not check this apply."}
	}
	if strings.ContainsRune(c.bin, filepath.Separator) {
		named := c.bin
		if !filepath.IsAbs(named) {
			named = filepath.Join(c.dir, named)
		}
		a, errA := filepath.EvalSymlinks(named)
		b, errB := filepath.EvalSymlinks(trusted)
		if errA != nil || errB != nil || a != b {
			return verdict{"ask", fmt.Sprintf("This runs %s, not the kubectl on the PATH, so DeployVouch can't be sure what it applies. A person should confirm it.", c.bin)}
		}
	}
	at := func(p string) string {
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(c.dir, p)
	}
	args := []string{"--plan-name", c.plan}
	for _, f := range files {
		args = append(args, "--manifests", at(f))
	}
	for _, k := range kustomize {
		cmd := exec.Command(trusted, "kustomize", at(k))
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		if err := cmd.Run(); err != nil {
			return verdict{"ask", fmt.Sprintf("DeployVouch could not build %s with kubectl kustomize (%s), so it could not check it.", k, strings.TrimSpace(errb.String()))}
		}
		tmp, err := os.CreateTemp("", "deployvouch-kustomize-*.yaml")
		if err != nil {
			return verdict{"ask", "DeployVouch could not check this apply: " + err.Error()}
		}
		defer os.Remove(tmp.Name())
		tmp.Write(out.Bytes())
		tmp.Close()
		args = append(args, "--manifests", tmp.Name())
	}
	for _, pair := range [][2]string{{"-n", "--namespace"}, {"--namespace", "--namespace"}, {"--context", "--context"}, {"--field-manager", "--field-manager"}} {
		if v := c.flag(pair[0]); len(v) > 0 {
			args = append(args, pair[1], v[len(v)-1])
		}
	}
	if c.has("--server-side") {
		args = append(args, "--server-side")
	}
	if v := c.flag("--kubeconfig"); len(v) > 0 {
		os.Setenv("KUBECONFIG", at(v[len(v)-1]))
	}
	return runGate(c.dir, args, "change")
}

// hasSkipped reports whether a folder passed with -f holds a file the gate leaves out of folders.
func hasSkipped(dir, f string) bool {
	if !filepath.IsAbs(f) {
		f = filepath.Join(dir, f)
	}
	entries, err := os.ReadDir(f)
	if err != nil {
		return false
	}
	for _, e := range entries {
		switch strings.ToLower(e.Name()) {
		case "kustomization.yaml", "kustomization.yml", "chart.yaml", "values.yaml", "values.yml":
			return true
		}
	}
	return false
}

// touchedBeforeFiles reports whether a command earlier in the same line could change the YAML
// between the check and the apply.
func touchedBeforeFiles(c tfCall, files []string) bool {
	for _, f := range files {
		c.plan = f
		if touchedBefore(c) {
			return true
		}
	}
	return len(files) == 0 && len(c.before) > 0
}
