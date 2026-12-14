// Package docs serves the repository's command reference in offline CLI builds.
package docs

import (
	_ "embed"
	"regexp"
	"strings"
)

//go:embed cli.md
var manual string

// A command has a level-three heading. Keep its examples with its flag table.
// Report commands also share an introduction, including the signature policy.
func section(heading string) string {
	if strings.ContainsAny(heading, "\r\n") {
		return ""
	}
	_, rest, found := strings.Cut(manual, "\n"+heading+"\n")
	if !found {
		return ""
	}
	body, _, _ := strings.Cut(rest, "\n##")
	return strings.TrimSpace(body)
}

var (
	link     = regexp.MustCompile(`\[([^]\n]+)\]\([^)]+\)`)
	emphasis = strings.NewReplacer("`", "", "**", "")
)

// Topic returns a plain terminal view of a command or reference topic.
func Topic(name string) (string, bool) {
	heading := "dv " + name
	var body string
	switch name {
	case "exits", "env":
		heading = map[string]string{"exits": "Exit codes", "env": "Environment variables"}[name]
		body = section("## " + heading)
	case "receipt":
		body = "dv receipt show FILE\ndv receipt verify [--public-key KEY] FILE...\n\nUse dv help receipt show or dv help receipt verify for examples."
	default:
		body = section("### " + heading)
		switch name {
		case "history", "dashboard", "export", "compare", "notify":
			if body != "" {
				body += "\n\n" + section("## Reports")
			}
		}
	}
	if body == "" {
		return "", false
	}
	var out strings.Builder
	out.WriteString(heading + "\n\n")
	code := false
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "```") {
			code = !code
			continue
		}
		switch {
		case code:
			line = "  " + line
		case strings.HasPrefix(line, "| ---"):
			continue
		default:
			if strings.HasPrefix(line, "| ") {
				line = strings.ReplaceAll(strings.Trim(line, "| "), " | ", "    ")
			}
			line = link.ReplaceAllString(line, "$1")
			line = emphasis.Replace(line)
		}
		out.WriteString(line + "\n")
	}
	return out.String(), true
}
