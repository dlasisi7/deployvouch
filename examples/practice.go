package examples

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Select handles the same role names in dv help, dv demo and the web catalog.
func Select(topic string) ([]Scenario, error) {
	all, err := Catalog()
	if err != nil {
		return nil, err
	}
	aliases := map[string]string{
		"ci": "devops", "cicd": "devops", "pipeline": "devops",
		"platform": "kubernetes", "k8s": "kubernetes", "google": "gcp",
		"oncall": "sre", "sysadmin": "backup", "dba": "backup",
		"agent": "agents", "compliance": "audit", "evidence": "audit",
		"manager": "release", "developer": "api", "testing": "qa",
	}
	topic = strings.ToLower(topic)
	if key, ok := aliases[topic]; ok {
		topic = key
	}
	var matches []Scenario
	for _, s := range all {
		if s.ID == topic || topic == "roles" || topic == "list" ||
			(topic == "cloud" && (s.ID == "aws" || s.ID == "azure" || s.ID == "gcp")) {
			matches = append(matches, s)
		}
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("unknown example %q. Run dv demo list", topic)
	}
	return matches, nil
}

func List(out io.Writer, entries []Scenario) {
	fmt.Fprintln(out, "Practice locally with embedded samples. No deployment or account required.")
	for _, s := range entries {
		fmt.Fprintf(out, "  dv demo %-12s %-36s %s\n", s.ID, s.Role, s.Title)
	}
	fmt.Fprintln(out, "\nRun dv demo cloud for AWS, Azure and Google Cloud together.")
	fmt.Fprintln(out, "Use dv help ROLE for a walkthrough or dv demo ROLE --out NEW_DIR for runnable files.")
}

func (l Lesson) Guide() string {
	return fmt.Sprintf(`# %s

%s · Offline practice

%s

    %s

Run these commands separately from the directory containing the example files.
The first result is intentional. These examples use a POSIX shell.

## 1. Check the original

    %s

%s · exit %d
%s

## 2. %s

%s

    %s

%s · exit %d
%s

## 3. Use it in your project

%s

    %s

The files are synthetic. A passing example says nothing about your current production environment.
`, l.Title, l.Role, l.Situation, strings.ReplaceAll(l.Evidence, "\n", "\n    "),
		l.First.Command, l.First.Outcome, l.First.Code, l.First.Detail,
		l.Fix, l.Why, l.Second.Command, l.Second.Outcome, l.Second.Code, l.Success, l.Next, l.Project)
}

// Each export contains the exact inputs checked above, plus a standalone guide.
func (l Lesson) export(write func(string, []byte) error) error {
	if err := write("README.md", []byte(l.Guide())); err != nil {
		return err
	}
	var names []string
	for name := range l.Files {
		if name != filepath.Base(name) || name == "." || name == ".." {
			return errors.New("invalid sample name")
		}
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := write(name, l.Files[name]); err != nil {
			return err
		}
	}
	return nil
}

func (l Lesson) Archive(out io.Writer) error {
	z := zip.NewWriter(out)
	if err := l.export(func(name string, data []byte) error {
		w, err := z.Create(l.ID + "/" + name)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}); err != nil {
		return err
	}
	return z.Close()
}

func (l Lesson) Save(dir string) error {
	if err := os.Mkdir(dir, 0755); err != nil {
		return fmt.Errorf("choose a new directory with an existing parent: %w", err)
	}
	return l.export(func(name string, data []byte) error {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
		if err != nil {
			return err
		}
		_, err = f.Write(data)
		closeErr := f.Close()
		if err != nil {
			return err
		}
		return closeErr
	})
}
