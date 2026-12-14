package main

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/dlasisi7/deployvouch/examples"
)

func roleHelp(name string, out io.Writer) (bool, error) {
	entries, err := examples.Select(name)
	if err != nil {
		return false, nil
	}
	if len(entries) != 1 {
		examples.List(out, entries)
		return true, nil
	}
	l, err := entries[0].Run()
	if err != nil {
		return true, err
	}
	fmt.Fprintf(out, "%s\n\n%s\n%s\n", l.Role, l.Title, l.Situation)
	fmt.Fprintf(out, "\nTry it locally\n  dv demo %s\n  dv demo %s --out %s-example\n  cd %s-example\n", l.ID, l.ID, l.ID, l.ID)
	fmt.Fprintf(out, "\nFirst check (expected exit %d)\n  %s\n", l.First.Code, l.First.Command)
	fmt.Fprintf(out, "\nAfter the change (expected exit 0)\n  %s\n\n%s\n", l.Second.Command, l.Success)
	fmt.Fprintf(out, "\nUse your own files\n%s\n  %s\n", l.Next, l.Project)
	return true, nil
}

func roleDemo(args []string, out io.Writer) error {
	usage := errors.New("usage: dv demo list | dv demo cloud | dv demo ROLE [--out NEW_DIR]")
	if len(args) != 1 && (len(args) != 3 || args[1] != "--out" || args[2] == "") {
		return usage
	}
	entries, err := examples.Select(args[0])
	if err != nil {
		return err
	}
	if len(args) > 1 && len(entries) != 1 {
		return errors.New("choose a single example to export. Run dv demo list")
	}
	if strings.EqualFold(args[0], "list") || strings.EqualFold(args[0], "roles") {
		examples.List(out, entries)
		return nil
	}
	fmt.Fprintln(out, "Offline practice · only the included samples are checked.")
	for _, entry := range entries {
		l, err := entry.Run()
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "\n%s · %s\n%s\n\n%s · exit %d\n%s\n\n%s\n%s · exit %d\n%s\n",
			l.Role, l.Title, l.Evidence, l.First.Outcome, l.First.Code, l.First.Detail, l.Fix,
			l.Second.Outcome, l.Second.Code, l.Success)
		if len(args) == 3 {
			if err := l.Save(args[2]); err != nil {
				return err
			}
			fmt.Fprintf(out, "\nSaved examples and commands in %s. Open README.md before running them.\n", args[2])
		} else {
			fmt.Fprintf(out, "\nTry it yourself with dv help %s\n", l.ID)
		}
	}
	return nil
}
