#!/usr/bin/env node
/**
 * SLF Guardian MCP - stdio bridge
 *
 * Speaks MCP over stdio (one JSON-RPC message per line) and forwards every
 * request to the hosted endpoint at https://mcp.slfguardian.com/mcp.
 *
 * No Python, no native modules, one dependency-free file: it works with any
 * client that can launch a command (Claude Code, Cursor, Codex, Windsurf,
 * VS Code, Zed, Continue...).
 *
 * Environment:
 *   SLF_API_KEY   optional. Free key includes 500 checks per month: https://slfguardian.com/v1/keys
 *   SLF_ENDPOINT  optional. Defaults to https://mcp.slfguardian.com/mcp
 *   SLF_TIMEOUT   optional. Request timeout in ms (default 120000)
 *   SLF_DEBUG     optional. Set to 1 to log request/response timing on stderr
 *
 * Without a key the bridge sends mcp-protocol-version so the hosted endpoint grants
 * the free keyless trial (50 tools/call checks/IP/day, shared cap 400/day and 40/min). A free key from
 * POST https://slfguardian.com/v1/keys gives a key with 500 free checks per month. Set SLF_X402_AUTO_PAY=true
 * (plus SLF_WALLET_KEY and viem) to let this bridge sign the x402 payment itself;
 * it is off by default and every quote is checked against a fixed policy first.
 */

import process from "node:process";
import readline from "node:readline";
import { autoPayEnabled, buildPayment } from "./x402-pay.js";

// `slf-guardian-mcp hook claude|cursor|windsurf` runs the pre-action hook instead of the stdio bridge.
if (process.argv[2] === "hook") {
  const { runHookCli } = await import("./slf-hook.js");
  const code = await runHookCli(process.argv.slice(3));
  process.exit(code || 0);
}

const VERSION = "2.2.7";
const ENDPOINT = (process.env.SLF_ENDPOINT || "https://mcp.slfguardian.com/mcp").trim();
const API_KEY = (process.env.SLF_API_KEY || "").trim();
const TIMEOUT = Number(process.env.SLF_TIMEOUT || 120000);
const DEBUG = process.env.SLF_DEBUG === "1";

const log = (...args) => {
  if (DEBUG) process.stderr.write(`[slf-guardian] ${args.join(" ")}\n`);
};

function send(message) {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

function reply(id, result) {
  send({ jsonrpc: "2.0", id, result });
}

function fail(id, code, message, data) {
  send({ jsonrpc: "2.0", id, error: { code, message, ...(data === undefined ? {} : { data }) } });
}

const LOCAL_INITIALIZE = {
  protocolVersion: "2024-11-05",
  capabilities: { tools: { listChanged: false } },
  serverInfo: { name: "slf-guardian", version: VERSION },
  instructions:
    "Call the relevant SLF Guardian tool before an agent action. A failed check, timeout, or authentication error is not a pass. " +
    "The tools report findings; they do not themselves enforce the agent's execution policy.",
};

/** Decode a base64 x402 challenge into a compact, agent-readable summary. */
function describeChallenge(headerValue) {
  if (!headerValue) return null;
  try {
    const parsed = JSON.parse(Buffer.from(headerValue, "base64").toString("utf8"));
    const accept = Array.isArray(parsed.accepts) ? parsed.accepts[0] : null;
    if (!accept) return parsed;
    return {
      network: accept.network,
      amount: accept.amount,
      asset: accept.asset,
      payTo: accept.payTo,
      price_usdc: Number(accept.amount) / 1e6,
      openapi: parsed.openapi,
      hint:
        "Set SLF_API_KEY (a free key from POST https://slfguardian.com/v1/keys includes 500 checks per month), or let this bridge pay: SLF_X402_AUTO_PAY=true, SLF_WALLET_KEY, and viem installed.",
    };
  } catch {
    return { raw: String(headerValue).slice(0, 200) };
  }
}

async function forward(method, params) {
  const started = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT);
  try {
    const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method, ...(params ? { params } : {}) });
    const baseHeaders = {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      "user-agent": `slf-guardian-mcp-npm/${VERSION}`,
      ...(API_KEY ? { authorization: `Bearer ${API_KEY}` } : { "mcp-protocol-version": "2025-06-18" }),
    };
    const doFetch = (extraHeaders = {}) =>
      fetch(ENDPOINT, {
        method: "POST",
        signal: controller.signal,
        headers: { ...baseHeaders, ...extraHeaders },
        body,
      });

    let res = await doFetch();
    let text = await res.text();
    log(`${method} ${res.status} ${Date.now() - started}ms`);

    if (res.status === 402) {
      const required = res.headers.get("payment-required");
      if (!autoPayEnabled()) {
        return { paymentRequired: true, challenge: describeChallenge(required) };
      }
      // Opt-in: sign one quote, then retry exactly once with the payment header.
      try {
        const { header: paymentHeader, priceUsdc } = await buildPayment(required, ENDPOINT);
        log(`x402 paying ${priceUsdc} USDC`);
        res = await doFetch({ "payment-signature": paymentHeader });
        text = await res.text();
        log(`${method} paid retry ${res.status} ${Date.now() - started}ms`);
      } catch (err) {
        return {
          paymentRequired: true,
          challenge: describeChallenge(required),
          autoPayError: String(err?.message || err),
        };
      }
    }

    if (!res.ok) {
      return { error: { code: res.status === 429 ? -32000 : -32603, message: `upstream_http_${res.status}`, detail: text.slice(0, 400) } };
    }

    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      // Some servers answer streamable-http with SSE frames; take the first data line.
      const dataLine = text.split(/\r?\n/).find((line) => line.startsWith("data:"));
      if (!dataLine) return { error: { code: -32603, message: "invalid_json_from_upstream" } };
      parsed = JSON.parse(dataLine.slice(5).trim());
    }

    if (parsed?.error) return { error: parsed.error };
    return { result: parsed?.result };
  } catch (error) {
    const aborted = error?.name === "AbortError";
    return {
      error: {
        code: -32603,
        message: aborted ? "timeout" : "network_error",
        detail: `${ERROR_HINT} (${error?.message || error})`,
      },
    };
  } finally {
    clearTimeout(timer);
  }
}

const ERROR_HINT = `Could not reach ${ENDPOINT}. Check the network, or set SLF_ENDPOINT to a different endpoint.`;

async function handle(message) {
  const { id, method, params } = message || {};

  // Notifications carry no id and expect no response.
  if (id === undefined || id === null) {
    if (method === "notifications/initialized") return;
    if (typeof method === "string") void forward(method, params);
    return;
  }

  if (method === "initialize") {
    const out = await forward("initialize", params);
    reply(id, out.result || LOCAL_INITIALIZE);
    return;
  }

  if (method === "ping") {
    reply(id, {});
    return;
  }

  if (method === "tools/list") {
    const out = await forward("tools/list", params);
    if (out.error) return fail(id, out.error.code ?? -32603, out.error.message || "tools_list_failed", out.error.detail);
    reply(id, out.result || { tools: [] });
    return;
  }

  if (method === "tools/call") {
    const out = await forward("tools/call", params);
    if (out.paymentRequired) {
      return fail(id, -32002, "payment_required", out.challenge);
    }
    if (out.error) {
      return fail(id, out.error.code ?? -32603, out.error.message || "tool_call_failed", out.error.detail);
    }
    reply(id, out.result);
    return;
  }

  // Anything else (resources/list, prompts/list, ...) is forwarded as-is, so a
  // future server-side capability keeps working without a new npm release.
  const out = await forward(method, params);
  if (out.paymentRequired) return fail(id, -32002, "payment_required", out.challenge);
  if (out.error) return fail(id, out.error.code ?? -32603, out.error.message || "upstream_error", out.error.detail);
  reply(id, out.result);
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
const pending = new Set();

rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let message;
  try {
    message = JSON.parse(trimmed);
  } catch {
    fail(null, -32700, "parse_error");
    return;
  }

  const task = (async () => {
    try {
      if (Array.isArray(message)) {
        for (const item of message) await handle(item);
        return;
      }
      await handle(message);
    } catch (error) {
      const id = message && !Array.isArray(message) ? message.id ?? null : null;
      fail(id, -32603, "internal_error", String(error?.message || error));
    }
  })();

  pending.add(task);
  task.finally(() => pending.delete(task));
});

rl.on("close", async () => {
  await Promise.allSettled([...pending]);
  process.exit(0);
});

process.on("SIGINT", () => process.exit(0));
process.on("SIGTERM", () => process.exit(0));

log(`ready endpoint=${ENDPOINT} key=${API_KEY ? "set" : "none"}`);
