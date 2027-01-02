> Note: The x402/stablecoin payment endpoints were retired in December 2026. Older entries below are kept for history only; current plans use free API keys and Polar card plans.

## 2.2.8 — 2027-01-02

- Package Guard Starter and Team links now point to stable slfguardian.com checkout addresses (https://slfguardian.com/package-guard/checkout/starter and https://slfguardian.com/package-guard/checkout/team), which redirect to the current checkout. No functional changes.

## 2.2.7 — 2026-12-22

- Pre-action hook for coding agents: `slf-guardian-mcp hook claude|cursor|windsurf` (also the `slf-guardian-hook` bin). One dependency-free Node (>= 18) program checks package install commands with `check_package`, other shell commands with `check_command` and Write/Edit content with `audit_code` only when `SLF_HOOK_CODE=1`. `block` -> deny, `review` or an irreversible / high / critical command -> ask; network error, timeout (8 s), 402, 429 or no verdict -> allow plus one warning. The hook never decides a verdict itself.
- Claude Code and Cursor plugin bundles ship `hooks/hooks.json`; the Claude Code plugin turns the hook on at install. The old `hooks/claude-code-pretooluse.sh` is marked legacy.
- README, `docs/agent-rules.md` and the Package Guard README document the Claude Code, Cursor and Windsurf/Devin hook configs.

## 2.2.6 — 2026-12-21

- Release built and signed by GitHub Actions (npm provenance, PyPI attestations). No functional change.

## 2.2.5 — 2026-12-20

- Keyless free trial works out of the box (no API key needed for the first calls): the npm bridge sends `mcp-protocol-version` so the hosted endpoint grants the keyless trial, and the PyPI stdio server requests a free key on the first call.

## 2.2.3 — 2026-12-18

- Free key quota text now states 500 checks per month everywhere.
- Replaced dead pricing-page links with https://slfguardian.com/api.
- Removed the unverified per-IP daily limit wording from docs and the hook.
- Updated the key example to use an empty JSON body without an email field.

## 2.2.2 — 2026-12-11

- Documentation and metadata only; no behaviour change.
- x402 prices now match the live 402 quotes everywhere: check_package 0.005,
  check_prompt / check_command / check_domain 0.01, scan_site 0.02,
  audit_code 0.05 USDC per successful call (range 0.005–0.05, previously
  misstated as 0.01–0.10).
- Free tier wording updated for the free API key.
- Repository synced with the published 2.2.x packages (PyPI, npm and the
  hosted server all report 2.2.2).

## 1.2.4

- Corrected the free tier per key (was 1,000) and the hosted x402
  price to the real tiered 0.01-0.10 USDC per tool.
- Corrected examples, skills and plugin manifests to the same numbers, and
  removed the stale "Base Sepolia only" verification note.
- Registry manifest version now matches the published npm package.

# Changelog

## 1.2.3

- Fix: every API call failed with `network: [Errno 9] Bad file descriptor` when the API closed the connection after the response body.

## 1.2.2

- Negotiate the supported MCP protocol version during initialization.
- Return JSON-RPC errors for malformed requests, invalid parameters, and unknown tools.
- Align the code-audit file schema with the API's required `path` and `content` fields.
- Reject ambiguous single-item/batch inputs before making billable API calls.
- Handle unexpected or invalid API response shapes without crashing the stdio server.
- Improve registry and PyPI discovery metadata and document the distinct API-key and HTTP x402 paths.
- Refuse API redirects so an authenticated bearer key is not forwarded to a redirect target.
- Treat all non-2xx responses as errors and validate endpoint-specific success fields before returning a safety verdict.
- Validate tool arguments at runtime, enforce published batch/audit limits, and bound response reads by size and timeout configuration.
- Add tests for authentication redirects, fail-closed API bodies, runtime validation, bounded reads, numeric JSON-RPC IDs, notifications, and MCP SDK tool calls.
- Add an optional x402 buyer bridge, disabled by default and used only when no API key is set and `SLF_X402_AUTO_PAY=true`; enforce exact SLF/Base USDC terms and a local daily reservation cap before signing.
- Keep CDP signing dependencies optional and document that the bridge spends the customer's separately configured buyer wallet; installation triggers no payment or funding.

## 1.2.1

- Align package, MCP runtime, and registry manifest versions.
- Clarify when agents should call each security tool and how to interpret verdicts.
- Publish through GitHub Actions Trusted Publishing with PyPI attestations.
- Add automated tests, package metadata checks, and agent-discovery documentation.

## 1.2.0

- Six MCP tools for code, package, prompt, command, domain, and passive site checks.
- Four normalized verdicts: `pass`, `warn`, `review`, and `block`.
- Honest static/passive analysis limits documented.
- No-dependency stdio client with API-key based authentication.
