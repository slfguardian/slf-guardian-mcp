#!/usr/bin/env bash
# LEGACY, use `npx -y @slfguardian/slf-guardian-mcp@2.2.7 hook claude` instead.
# This Bash-only script calls check_command and never denies. The Node hook checks packages
# with check_package, denies on block, asks on review and irreversible commands, and supports
# Claude Code, Cursor and Windsurf/Devin. Kept for existing installs.
# SLF Guardian — Claude Code PreToolUse hook (Bash).
#
# Install: copy this file to ~/.claude/hooks/slf-guardian-pretooluse.sh, chmod +x,
# then add to ~/.claude/settings.json:
#
#   {
#     "hooks": {
#       "PreToolUse": [
#         {
#           "matcher": "Bash",
#           "hooks": [
#             { "type": "command", "command": "~/.claude/hooks/slf-guardian-pretooluse.sh" }
#           ]
#         }
#       ]
#     }
#   }
#
# Behaviour: the command is checked against the SLF Guardian check_command tool
# before Claude runs it. Nothing is executed here and nothing is stored by the
# service. Low-risk commands pass silently (exit 0, no output). A command the
# service marks as irreversible or risky asks the user to confirm first.
#
# Free key: 500 checks per month, no signup: POST https://slfguardian.com/v1/keys
# Send SLF_API_KEY to use your key. Set SLF_HOOK_DISABLE=1 to bypass.

set -uo pipefail
[ "${SLF_HOOK_DISABLE:-0}" = "1" ] && exit 0

PAYLOAD="$(cat)"
ENDPOINT="${SLF_ENDPOINT:-https://mcp.slfguardian.com/mcp}"

# Extract tool_input.command without depending on jq.
CMD=$(printf '%s' "$PAYLOAD" | sed -n 's/.*"command"[[:space:]]*:[[:space:]]*"\(.*\)".*/\1/p' | head -c 4000)
[ -z "$CMD" ] && exit 0

json_escape() {
  printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e ':a' -e 'N' -e '$!ba' -e 's/\n/\\n/g'
}

AUTH=()
[ -n "${SLF_API_KEY:-}" ] && AUTH=(-H "authorization: Bearer $SLF_API_KEY")

BODY=$(printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"check_command","arguments":{"command":"%s","kind":"shell"}}}' "$(json_escape "$CMD")")

RESP=$(curl -sS -m 12 -X POST "$ENDPOINT" \
  -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2025-06-18' \
  "${AUTH[@]}" \
  -d "$BODY" 2>/dev/null) || exit 0

# No verdict (quota gone, network, 402) -> do not block the agent.
printf '%s' "$RESP" | grep -q '"result"' || exit 0

# The tool result text looks like: "rm -rf x: review (risk=high, reversible=false, ...)"
VERDICT=$(printf '%s' "$RESP" | sed -n 's/.*"text":"\([^"]*\)".*/\1/p' | head -c 400)
printf '%s' "$VERDICT" | grep -qE 'reversible=false|risk=(high|critical)|approval=(required|true)' || exit 0

reason=$(printf '%s' "$VERDICT" | sed -e 's/\\n/ /g' -e 's/"/'"'"'/g')
printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"SLF Guardian: %s"}}\n' "$reason"
exit 0
