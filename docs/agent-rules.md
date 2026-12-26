# Agent rules: make your agent call SLF Guardian before it acts

Copy one of these blocks into your agent's rules file. Each block contains the MCP connection (so the agent has the tools) and the one rule line that tells the agent when to call them.

- MCP endpoint: `https://mcp.slfguardian.com/mcp` (Streamable HTTP)
- Free: without a key, MCP clients that send `MCP-Protocol-Version` or `MCP-Session-Id` (or `X-SLF-Trial: 1`) get 50 keyless `tools/call` checks per IP per day on the hosted MCP endpoint, inside a shared cap of 400 per day and 40 per minute; other keyless `tools/call` requests, and calls after any limit, get HTTP 402 with instructions to get a free API key. Free key (500 checks per month, no signup): `POST https://slfguardian.com/v1/keys`. Or a free key with 500 checks per month (`curl -X POST https://slfguardian.com/v1/keys`, no signup)
- Docs: https://slfguardian.com/api

## Step 1 (recommended): enforce it with a hook

The rule line below depends on the agent. A hook runs the check before the command executes: `block` denies the call and `review` or an irreversible command asks the user first. One dependency-free Node (>= 18) program handles Claude Code, Cursor and Windsurf/Devin:

```sh
npx -y @slfguardian/slf-guardian-mcp@2.2.7 hook claude    # Claude Code
npx -y @slfguardian/slf-guardian-mcp@2.2.7 hook cursor    # Cursor
npx -y @slfguardian/slf-guardian-mcp@2.2.7 hook windsurf  # Windsurf / Devin Desktop
```

What it checks: package install commands (`npm|pnpm|yarn|bun add/install`, `pip|pip3|uv pip|poetry add|pipx install`) call `check_package` for every named package; other shell commands call `check_command`; Write/Edit content calls `audit_code` only when `SLF_HOOK_CODE=1`. Verdict mapping: `check_package` block = deny, review = ask, warn/pass = allow; `check_command` block = deny, and review, an irreversible command, a high/critical finding or `needs_human_approval` = ask; `audit_code` block = ask. The hook never decides a verdict itself. Network error, timeout (8 s), 402, 429 or no verdict = allow plus one warning on stderr. `SLF_HOOK_DISABLE=1` bypasses it. It uses `SLF_API_KEY` if set; without a key it creates one free no-signup key on first use (500 checks/month) and stores it in `~/.slf-guardian/hook-key.json` (0600). `go get`, `cargo add` and `gem install` are checked with `check_command`, because `check_package` covers npm and PyPI only. The hook ships in `slf-guardian-mcp` 2.2.7 and later; the pinned `@2.2.7` makes an older npm version fail open instead of starting the stdio bridge. Cursor has no ask for some events: where the client has no ask, ask is shown as a block with "needs your confirmation"; Windsurf/Devin has no ask, so ask is a block with that text.

Claude Code (`~/.claude/settings.json` or `.claude/settings.json`):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          { "type": "command", "command": "npx -y @slfguardian/slf-guardian-mcp@2.2.7 hook claude", "timeout": 15 }
        ]
      },
      {
        "matcher": "Write|Edit",
        "hooks": [
          { "type": "command", "command": "npx -y @slfguardian/slf-guardian-mcp@2.2.7 hook claude", "timeout": 15 }
        ]
      }
    ]
  }
}
```

Cursor (`.cursor/hooks.json` or `~/.cursor/hooks.json`):

```json
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [
      { "command": "npx -y @slfguardian/slf-guardian-mcp@2.2.7 hook cursor", "timeout": 15 }
    ]
  }
}
```

Windsurf / Devin Desktop (`.devin/hooks.v1.json`; user level: the `"hooks"` key in `~/.config/devin/config.json`):

```json
{
  "PreToolUse": [
    {
      "matcher": "exec",
      "hooks": [
        { "type": "command", "command": "npx -y @slfguardian/slf-guardian-mcp@2.2.7 hook windsurf", "timeout": 15 }
      ]
    }
  ]
}
```

## Step 2: add the rule to your agent

## Any agent: `AGENTS.md`

```markdown
## Security checks (SLF Guardian)

MCP server `slf-guardian` at `https://mcp.slfguardian.com/mcp` (Streamable HTTP).

Before installing a package, running a shell or SQL command, delivering code, or opening an untrusted link, call SLF Guardian first and follow its verdict (block = do not proceed).
```

## Claude Code: `CLAUDE.md`

Add the MCP server once:

```bash
claude mcp add --transport http slf-guardian https://mcp.slfguardian.com/mcp
```

Then add this to `CLAUDE.md` (project or user level):

```markdown
## Security checks (SLF Guardian)

Before installing a package, running a shell or SQL command, delivering code, or opening an untrusted link, call SLF Guardian first and follow its verdict (block = do not proceed).
```

Alternative: install the plugin (`/plugin marketplace add slfguardian/slf-guardian-plugins`, `/plugin install slf-guardian@slf-guardian-plugins`), which connects the MCP server and adds the skill that says when each tool is worth calling.

## Cursor: `.cursor/rules/slf-guardian.mdc`

Add the server to `~/.cursor/mcp.json` (or `.cursor/mcp.json`):

```json
{ "mcpServers": { "slf-guardian": { "type": "http", "url": "https://mcp.slfguardian.com/mcp" } } }
```

Then create `.cursor/rules/slf-guardian.mdc`:

```markdown
---
description: Call SLF Guardian before installing packages, running commands, delivering code or opening untrusted links
alwaysApply: true
---

Before installing a package, running a shell or SQL command, delivering code, or opening an untrusted link, call SLF Guardian first and follow its verdict (block = do not proceed).
```

## Windsurf: `.windsurfrules`

Add the server to `~/.codeium/windsurf/mcp_config.json`:

```json
{ "mcpServers": { "slf-guardian": { "serverUrl": "https://mcp.slfguardian.com/mcp" } } }
```

Then add this to `.windsurfrules`:

```text
Before installing a package, running a shell or SQL command, delivering code, or opening an untrusted link, call SLF Guardian first and follow its verdict (block = do not proceed).
```

## GitHub Copilot: `.github/copilot-instructions.md`

Add the server to `.vscode/mcp.json`:

```json
{ "servers": { "slf-guardian": { "type": "http", "url": "https://mcp.slfguardian.com/mcp" } } }
```

Then add this to `.github/copilot-instructions.md`:

```markdown
Before installing a package, running a shell or SQL command, delivering code, or opening an untrusted link, call SLF Guardian first and follow its verdict (block = do not proceed).
```

## Cline: `.clinerules`

Add the server in Cline's MCP settings (`cline_mcp_settings.json`):

```json
{ "mcpServers": { "slf-guardian": { "type": "streamableHttp", "url": "https://mcp.slfguardian.com/mcp" } } }
```

Then add this to `.clinerules`:

```text
Before installing a package, running a shell or SQL command, delivering code, or opening an untrusted link, call SLF Guardian first and follow its verdict (block = do not proceed).
```

## What the agent gets back

Each tool returns a verdict with findings: `pass` (or `allow`), `warn`, `review` or `block`.

- `block` — stop and explain the finding. Do not reword the input to chase a pass.
- `review` — pause and ask the user before a consequential action.
- `pass` — a limited signal from one check, not proof that safety.
- Error, timeout, 401, 402, 429 or malformed result — fail closed for consequential actions; never pretend the check passed.

The tools are: `check_package`, `check_command`, `audit_code`, `check_prompt`, `check_domain`, `scan_site`, `check_mcp_server` and `check_data_leak`.
