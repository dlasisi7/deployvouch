package verify

import (
	"errors"
	"strings"
)

// NextStep returns only fixed guidance. Evidence may contain credentials.
func NextStep(kind, detail string) string {
	d := strings.ToLower(detail)
	has := func(terms ...string) bool {
		for _, t := range terms {
			if strings.Contains(d, t) {
				return true
			}
		}
		return false
	}
	switch {
	case strings.HasPrefix(d, "json contract mismatch"):
		return "Check the response serializer and the client that reads this field. Update the contract only after reviewing the change."
	case strings.HasPrefix(d, "json contract could not be checked"):
		return "Check that the endpoint or file contains a single valid JSON response within 1 MiB."
	case has("timeout", "deadline", "timed out"):
		return "No timely response. Check DNS, routing and service logs before increasing the timeout."
	case has("latency budget"):
		return "Compare response times with the last release. Inspect slow dependencies and cache misses."
	case has("returned 502", "returned 503", "returned 504"):
		return "Check upstream health, gateway timeouts and recent service logs before retrying."
	case has("returned 401", "returned 403", "accessdenied"):
		return "Confirm the verifier identity and its read permissions on this target."
	case has("does not exist", "not found", "absent", "missing", "empty", "not json"):
		return "Evidence is missing. Confirm the output path, response format and required fields."
	case kind == "fleet":
		return "Check the target environment, snapshot time, running digest and pending or draining replicas."
	case has("expected", "does not contain", "does not match"):
		return "Compare expected and observed values. Check rollout progress, traffic routing and cached responses."
	case kind == "command":
		return "Check the probe exit status, working directory and installed tools."
	default:
		return "Check the target and verifier access. Repeat the check before changing the deployment."
	}
}

// Preflight detects incomplete assertions without invoking a probe.
func (c Check) Preflight() error {
	for _, list := range c.asserts() {
		for _, a := range *list {
			if a.blank != "" {
				return errors.New("empty assertion after expansion. Set the referenced environment variable.")
			}
		}
	}
	return c.validate()
}
