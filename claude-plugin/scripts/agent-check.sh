#!/bin/sh
# Runs deployvouch agent-check on the command Claude is about to run.
if command -v deployvouch > /dev/null 2>&1; then
	exec deployvouch agent-check
fi
# Without the binary nothing can be checked. Only Terraform commands need it, so every other
# command goes on as usual, and a Terraform one asks the person.
event=$(cat)
# Look at the command only. The event also holds paths, which may name a Terraform folder.
if command -v jq > /dev/null 2>&1; then
	command=$(printf '%s' "$event" | jq -r '.tool_input.command // empty')
else
	command=$(printf '%s' "$event" | sed -e 's/"cwd"[[:space:]]*:[[:space:]]*"[^"]*"//g' -e 's/"transcript_path"[[:space:]]*:[[:space:]]*"[^"]*"//g')
fi
case "$command" in
	*terraform* | *tofu* | *terragrunt*)
		printf '%s\n' '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"The DeployVouch plugin is on, but the deployvouch program is not installed, so this Terraform command was not checked. Install it with: curl -fsSL https://deployvouch.com/install.sh | sh (or brew install dlasisi7/tap/deployvouch)."}}'
		;;
esac
exit 0
