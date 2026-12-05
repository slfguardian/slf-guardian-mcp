# @slfguardian/slf-guardian-mcp

Pre-action security checks for AI agents, over MCP.

Six tools answer one question each, before the agent acts:

| Tool | Question it answers |
|---|---|
| `audit_code` | Is this code safe to deliver or run? |
| `check_package` | Is this dependency real and safe to install? |
| `check_prompt` | Does this text or page carry instructions aimed at me? |
| `check_command` | Can this shell or SQL command be undone? |
| `check_domain` | Is this domain safe to trust? |
| `scan_site` | What does this site expose from the outside? |

Static analysis only: nothing submitted is stored, nothing is executed.

This package is a dependency-free Node bridge. It speaks MCP over stdio and
forwards every request to the hosted endpoint, so a client needs **no Python,
no `uvx`, no API key** to try it.

## Install

Any MCP client that can launch a command:

```json
{
  "mcpServers": {
    "slf-guardian": {
      "command": "npx",
      "args": ["-y", "@slfguardian/slf-guardian-mcp"]
    }
  }
}
```

Claude Code:

```bash
claude mcp add slf-guardian -- npx -y @slfguardian/slf-guardian-mcp
```

Cursor, Windsurf, Zed, Continue: use the same `command` / `args` pair in
`mcp.json`. VS Code (`mcp.json`):

```json
{
  "servers": {
    "slf-guardian": { "type": "stdio", "command": "npx", "args": ["-y", "@slfguardian/slf-guardian-mcp"] }
  }
}
```

## Free trial, then pay per call

- **50 calls per IP per day** with no signup, reset daily at UTC midnight. Responses carry `X-SLF-Free-Trial: true` and `X-SLF-Free-Trial-Remaining`.
- After that the endpoint answers `402` with x402 payment terms: **0.01 to 0.10 USDC per tool call depending on the tool** on Base (`eip155:8453`). This package surfaces those terms as a
  JSON-RPC error (`-32002 payment_required`) so the calling agent can decide.
- A free API key with **50 calls** is available at
  <https://slfguardian.com/v1/keys>.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `SLF_API_KEY` | none | Free key or paid key. Adds `Authorization: Bearer` to every call. |
| `SLF_ENDPOINT` | `https://mcp.slfguardian.com/mcp` | Point at another compatible endpoint. |
| `SLF_TIMEOUT` | `120000` | Request timeout in ms. |
| `SLF_DEBUG` | unset | `1` logs method, status and latency to stderr. |

With a key:

```json
{
  "mcpServers": {
    "slf-guardian": {
      "command": "npx",
      "args": ["-y", "@slfguardian/slf-guardian-mcp"],
      "env": { "SLF_API_KEY": "slf_live_..." }
    }
  }
}
```

## What it forwards

`initialize`, `tools/list`, `tools/call`, `ping` and any future method are sent
to the endpoint as-is, so a server-side capability never needs a new npm
release. Notifications are forwarded without a reply.

## Links

- Pricing and guarantees: <https://mcp.slfguardian.com/pricing>
- Discovery document: <https://mcp.slfguardian.com/.well-known/x402>
- OpenAPI 3.1: <https://mcp.slfguardian.com/openapi.json>
- Status: <https://mcp.slfguardian.com/status>
- Source: <https://github.com/slfguardian/slf-guardian-mcp>

A failed check, a timeout, or an authentication error is **not** a pass. The
tools report findings; they do not enforce the agent's execution policy.

MIT licensed.
