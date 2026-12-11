#!/bin/sh
# Runs deployvouch agent-check on the command Claude is about to run.
if command -v deployvouch > /dev/null 2>&1; then
	exec deployvouch agent-check
fi
# Without the binary nothing can be checked. Only Terraform commands and kubectl or Helm commands
# that change a cluster need it, so every other command goes on as usual and those ask the person.
event=$(cat)
# Look at the command only. The event also holds paths, which may name a Terraform folder.
if command -v jq > /dev/null 2>&1; then
	command=$(printf '%s' "$event" | jq -r '.tool_input.command // empty')
else
	command=$(printf '%s' "$event" | sed -e 's/"cwd"[[:space:]]*:[[:space:]]*"[^"]*"//g' -e 's/"transcript_path"[[:space:]]*:[[:space:]]*"[^"]*"//g')
fi
unchecked=no
lower=$(printf '%s' "$command" | tr '[:upper:]' '[:lower:]')
case "$lower" in
	*terraform* | *tofu* | *terragrunt*) unchecked=yes ;;
	*kubectl* | *helm*)
		# Pass only when every kubectl or helm in the command is followed straight away by a subcommand that just reads.
		uses=$(printf '%s' "$lower" | grep -Eo '(kubectl|helm)' | wc -l)
		reads=$(printf '%s' "$lower" | grep -Eo '(kubectl|helm) +(get|describe|logs|top|explain|version|api-resources|api-versions|cluster-info|diff|events|list|ls|status|history|template|lint|show|search|help)( |$)' | wc -l)
		[ "$uses" -eq "$reads" ] || unchecked=yes
		;;
esac
if [ "$unchecked" = yes ]; then
	printf '%s\n' '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"The DeployVouch plugin is on, but the deployvouch program is not installed, so this command was not checked. Install it with: curl -fsSL https://deployvouch.com/install.sh | sh (or brew install dlasisi7/tap/deployvouch)."}}'
fi
exit 0
