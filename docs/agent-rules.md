# Agent rules: make your agent call SLF Guardian before it acts

Copy one of these blocks into your agent's rules file. Each block contains the MCP connection (so the agent has the tools) and the one rule line that tells the agent when to call them.

- MCP endpoint: `https://mcp.slfguardian.com/mcp` (Streamable HTTP)
- Free: 50 keyless calls per IP per day on the hosted MCP endpoint; or a free key with 500 checks per month (`curl -X POST https://slfguardian.com/v1/keys`, no signup)
- Docs: https://slfguardian.com/api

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
