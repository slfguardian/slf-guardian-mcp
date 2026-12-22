# Local agent plugins — READY FOR CLIENT QA, NOT PUBLISHED

These bundles use the currently published `slf-guardian-mcp==2.2.7`. The hook needs `@slfguardian/slf-guardian-mcp@2.2.7` on npm; until that version is on npm the npx command exits non-zero (not 2) and the client fails open. Each plugin bundle itself is versioned `1.0.0`. No marketplace submission was made. Both packages contain the same 1024px square SLF Guardian shield/check icon; the Claude icon warning is now cleared.

## Claude Code

The plugin ships `hooks/hooks.json` (`PreToolUse` matcher `Bash` and `Write|Edit`, command `npx -y @slfguardian/slf-guardian-mcp@2.2.7 hook claude`, timeout 15 s) and declares it as `hooks` in `plugin.json`, so installing the plugin turns the pre-action hook on. The hook checks package installs with `check_package` and other shell commands with `check_command` (Write/Edit with `audit_code` only when `SLF_HOOK_CODE=1`); it fails open on network error, timeout, 402/429 or no verdict. The plugin requests `SLF_API_KEY` through Claude's `userConfig` with `sensitive: true` and passes it into the local MCP child process. Anthropic's official Claude Code CLI 2.1.311 was installed only in the sandbox's temporary HOME. `claude plugin validate ... --strict` passed with no warnings. The validator checks local plugin files; it does not perform Anthropic's marketplace security scan or policy review.

The actual interactive Claude session has not been launched because it would require a Claude account and model access. To test on a developer machine, run:

```bash
claude --plugin-dir distribution/plugins/claude-code
```

Then use `/mcp` and `/config` to verify the server appears and the key prompt is masked. Do not place a live key in repository files or logs.

## Cursor

The plugin ships `hooks/hooks.json` (`beforeShellExecution`, command `npx -y @slfguardian/slf-guardian-mcp@2.2.7 hook cursor`, timeout 15 s) and a project-level example in `examples/hooks.json` (`.cursor/hooks.json` with `"version": 1`). Cursor has no package check for non-shell events here; the hook answers `permission` allow / ask / deny. The plugin declares an `SLF_API_KEY` variable and references `${SLF_API_KEY}` in its bundled `mcp.json`. Cursor's official docs state plugin variables are configured in **Plugins → Configure** and are not stored in the plugin source. The Cursor CLI/UI is not installed in this sandbox, so this integration is structurally validated but not loaded in a real Cursor session. To test, place the folder under `~/.cursor/plugins/local/slf-guardian`, reload Cursor, configure the key in the UI, then verify the server in Customize.

## Scope and caveats

Both plugins bundle the same pre-action skill and local stdio MCP setup. They still require the customer to obtain an SLF API key. Each valid call consumes one credit; no API key is included. The published 2.2.7 package includes an optional x402 buyer bridge, but these bundles deliberately use API-key mode and do not enable auto-payment. No login, live API call, credit spend, marketplace submission or payment was performed by these tests.
