// Command walkthroughs generates a small static catalog from checked examples.
// The browser needs neither cloud credentials nor a subprocess to replay them.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"github.com/dlasisi7/deployvouch/examples"
)

type entry struct {
	examples.Lesson
	Zip []byte `json:"zip"`
}

func build() ([]entry, error) {
	cases, err := examples.Catalog()
	if err != nil {
		return nil, err
	}
	rows := make([]entry, 0, len(cases))
	for _, s := range cases {
		lesson, err := s.Run()
		if err != nil {
			return nil, err
		}
		var zip bytes.Buffer
		if err := lesson.Archive(&zip); err != nil {
			return nil, err
		}
		rows = append(rows, entry{lesson, zip.Bytes()})
	}
	return rows, nil
}

func main() {
	entries, err := build()
	if err == nil {
		err = json.NewEncoder(os.Stdout).Encode(entries)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
