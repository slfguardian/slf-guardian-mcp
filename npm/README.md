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

## Free API key, then pay per call

- Without `SLF_API_KEY`, the bridge sends the `mcp-protocol-version` header and the hosted endpoint grants the free keyless trial: 50 `tools/call` checks per IP per day, inside a shared cap of 400 per day and 40 per minute; after any limit the endpoint answers 402 with the x402 payment terms. Free key (500 checks per month, no signup): `POST https://slfguardian.com/v1/keys`.
- Without a key the hosted endpoint answers `402` with x402 payment terms: **0.005 to 0.05 USDC per tool call depending on the tool** (check_package 0.005; check_prompt, check_command and check_domain 0.01; scan_site 0.02; audit_code 0.05) on Base (`eip155:8453`). This package surfaces those terms as a
  JSON-RPC error (`-32002 payment_required`) so the calling agent can decide before paying. Payment is per successful call; failed calls are not billed.
- Free tier, no signup and no email: `POST https://slfguardian.com/v1/keys` with an empty body returns a
  `slf_live_...` key bound to your IP address. The key includes **500 free checks per month**; send it as
  `Authorization: Bearer` (the `SLF_API_KEY` variable below) and those calls cost nothing. For higher monthly volume with an API key, card plans are billed via [Polar](https://polar.sh):
  - **Starter:** $9 / month — 2,000 checks per month ([subscribe via Polar](https://buy.polar.sh/polar_cl_HrAM4nYxKI1GIO4cCxioS6yPQVaPfHAQ2UNGB4P5xaC))
  - **Team:** $19 / month — 10,000 checks per month ([subscribe via Polar](https://buy.polar.sh/polar_cl_nvGicOsZUjkHvuWJ5ZRe5IHUa8XXsosIMmpL713ZAEc))
  - **Extra checks:** $0.01 per check, prepaid via <team@slfguardian.com>
  One API key can be used with both the Security API / MCP server and [Package Guard](https://slfguardian.com/package-guard). Each product has its own monthly quota of checks.

### Let the bridge pay by itself (opt-in, off by default)

Set `SLF_X402_AUTO_PAY=true` and the bridge signs the 402 itself instead of asking
the agent: one EIP-3009 authorization per call, then one retry with the
`payment-signature` header. Every quote is checked first, so a surprising response
cannot move money elsewhere: only `mcp.slfguardian.com`, only Base USDC
(`eip155:8453`), only payTo `0x10aCe92514ca10242a5738C3B108f3195eF50974`, only at or
below your per-call cap, and only inside a daily budget kept in local state.

```bash
export SLF_X402_AUTO_PAY=true
export SLF_WALLET_KEY=0x...            # small hot wallet, never the main one
export SLF_X402_MAX_PRICE_USDC=0.01    # per call; covers check_package, check_prompt, check_command, check_domain
                                       # (raise to 0.05 to also allow scan_site 0.02 and audit_code 0.05)
export SLF_X402_MAX_DAILY_USDC=0.10    # per UTC day
```

Requirements: Node 18+, the `viem` dependency this package installs, and USDC on
Base in that wallet. Without the variable the bridge never signs and only reports
the terms, exactly as before. Failed calls are not billed; a successful one comes
back with `paid_usd` and the settlement transaction in the result.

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

- Pricing and guarantees: <https://slfguardian.com/api>
- Discovery document: <https://mcp.slfguardian.com/.well-known/x402>
- OpenAPI 3.1: <https://mcp.slfguardian.com/openapi.json>
- Status: <https://mcp.slfguardian.com/status>
- Source: <https://github.com/slfguardian/slf-guardian-mcp>

A failed check, a timeout, or an authentication error is **not** a pass. The
tools report findings; they do not enforce the agent's execution policy.

MIT licensed.
