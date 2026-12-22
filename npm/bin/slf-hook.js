/**
 * SLF Guardian hook for coding agents (Node >= 18, no dependencies).
 *
 * Usage:
 *   slf-guardian-mcp hook claude|cursor|windsurf
 *   npx -y @slfguardian/slf-guardian-mcp hook claude
 *
 * Reads the hook event JSON from stdin, calls the SLF Guardian API and maps the
 * API verdict to the client's allow / ask / deny answer:
 *   - package install commands (npm/pnpm/yarn/bun, pip/uv/pipx/poetry):
 *     check_package for every named package. block -> deny, review -> ask,
 *     warn/pass -> allow.
 *   - other shell commands: check_command. block -> deny; irreversible, high or
 *     critical finding, needs_human_approval or review -> ask; else allow.
 *   - Write/Edit tools (only when SLF_HOOK_CODE=1): audit_code. block -> ask.
 * The hook never decides a verdict itself. Network error, timeout (8 s), 402,
 * 429 or no verdict -> allow and one short warning on stderr. It never hangs
 * the agent. SLF_HOOK_DISABLE=1 bypasses the hook.
 *
 * Environment:
 *   SLF_API_KEY            optional. Free key: 500 checks per month, POST https://slfguardian.com/v1/keys
 *   SLF_API_BASE           optional. Defaults to https://slfguardian.com (tests use a local mock)
 *   SLF_HOOK_DISABLE       set to 1 to bypass the hook
 *   SLF_HOOK_CODE          set to 1 to also audit Write/Edit content with audit_code
 *   SLF_HOOK_TIMEOUT       optional. Total API budget in ms (default 8000)
 *   SLF_HOOK_STATE_DIR     optional. Where the auto-created free key is cached (default ~/.slf-guardian)
 */

import process from "node:process";
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const API_BASE = (process.env.SLF_API_BASE || "https://slfguardian.com").trim().replace(/\/+$/, "");
const DEFAULT_TIMEOUT_MS = 8000;
const DEFAULT_STDIN_MS = 1500;
const MAX_COMMAND_CHARS = 8000;
const MAX_CODE_CHARS = 60000;

const DECISION_RANK = { allow: 0, ask: 1, deny: 2 };

const NPM_CMDS = new Set(["npm", "pnpm", "yarn", "bun"]);
const NPM_VALUE_FLAGS = new Set([
  "--prefix", "--registry", "--cache", "--tag", "--omit", "--include", "--workspace", "-w",
  "--filter", "-F", "--cwd", "-C", "--dir", "--loglevel", "--userconfig",
]);
const PIP_VALUE_FLAGS = new Set([
  "-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "-f",
  "--find-links", "--target", "-t", "--platform", "--python-version", "--implementation", "--abi",
  "--prefix", "--root", "--cache-dir", "--timeout", "--retries", "--trusted-host", "--proxy",
  "--log", "--config-settings", "-C", "--global-option", "--install-option", "--only-binary",
  "--no-binary", "--src", "-e", "--editable",
]);
const WRAPPERS = new Set(["sudo", "env", "command", "exec", "time", "nohup", "nice", "builtin"]);

function writeOut(text) {
  if (text) process.stdout.write(text);
}

function warn(message) {
  process.stderr.write(`SLF Guardian hook: ${message}\n`);
}

function worst(a, b) {
  return (DECISION_RANK[b] || 0) > (DECISION_RANK[a] || 0) ? b : a;
}

function basename(token) {
  const parts = String(token).split(/[\\/]/);
  return parts[parts.length - 1].toLowerCase();
}

/** Split a shell command into simple-command segments (quotes respected). */
export function splitSegments(command) {
  const src = String(command || "");
  const segments = [];
  let tokens = [];
  let token = "";
  let hasToken = false;
  let quote = "";
  let segStart = 0;
  const pushToken = () => {
    if (hasToken) {
      tokens.push(token);
      token = "";
      hasToken = false;
    }
  };
  const pushSegment = (end) => {
    pushToken();
    const raw = src.slice(segStart, end).trim();
    if (tokens.length) segments.push({ raw, tokens });
    tokens = [];
  };
  for (let i = 0; i < src.length; i += 1) {
    const ch = src[i];
    if (quote) {
      if (ch === "\\" && quote === '"' && i + 1 < src.length) {
        token += src[i + 1];
        hasToken = true;
        i += 1;
        continue;
      }
      if (ch === quote) {
        quote = "";
        continue;
      }
      token += ch;
      hasToken = true;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      hasToken = true;
      continue;
    }
    if (ch === "\\" && i + 1 < src.length) {
      token += src[i + 1];
      hasToken = true;
      i += 1;
      continue;
    }
    if (ch === "&" && src[i + 1] === "&") {
      pushSegment(i);
      i += 1;
      segStart = i + 1;
      continue;
    }
    if (ch === "|" && src[i + 1] === "|") {
      pushSegment(i);
      i += 1;
      segStart = i + 1;
      continue;
    }
    if (ch === ";" || ch === "|" || ch === "\n") {
      pushSegment(i);
      segStart = i + 1;
      continue;
    }
    if (ch === "&") {
      // Single & (background) ends the segment too.
      pushSegment(i);
      segStart = i + 1;
      continue;
    }
    if (/\s/.test(ch)) {
      pushToken();
      continue;
    }
    token += ch;
    hasToken = true;
  }
  pushSegment(src.length);
  return segments;
}

function stripWrappersAndEnv(tokens) {
  let i = 0;
  while (i < tokens.length) {
    const t = tokens[i];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) {
      i += 1;
      continue;
    }
    if (WRAPPERS.has(basename(t))) {
      i += 1;
      while (i < tokens.length && tokens[i].startsWith("-")) {
        const flag = tokens[i];
        i += 1;
        if (["-u", "-g", "-p", "-C", "-h"].includes(flag) && i < tokens.length) i += 1;
      }
      continue;
    }
    break;
  }
  return tokens.slice(i);
}

function lookLikeUrlOrPath(t) {
  return (
    !t ||
    t.startsWith("-") ||
    t.startsWith(".") ||
    t.startsWith("/") ||
    t.startsWith("~") ||
    t.includes("://") ||
    t.startsWith("git+") ||
    t.startsWith("git@") ||
    /^(github|gitlab|bitbucket|file|link|portal):/.test(t) ||
    /\.(tgz|tar\.gz|whl|zip)$/i.test(t)
  );
}

function parseNpmSpec(token) {
  const t = String(token).trim();
  if (lookLikeUrlOrPath(t)) return null;
  let name = t;
  let version;
  if (t.startsWith("@")) {
    const at = t.indexOf("@", 1);
    if (at > 0) {
      name = t.slice(0, at);
      version = t.slice(at + 1);
    }
  } else {
    const at = t.indexOf("@");
    if (at > 0) {
      name = t.slice(0, at);
      version = t.slice(at + 1);
    }
  }
  if (!name || /\s/.test(name) || name.startsWith("-")) return null;
  if (version && !/^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/.test(version)) version = undefined;
  return version ? { name, version } : { name };
}

function parsePypiSpec(token) {
  let t = String(token).trim();
  if (lookLikeUrlOrPath(t)) return null;
  if (t.includes(" @ ")) return null;
  const semi = t.indexOf(";");
  if (semi >= 0) t = t.slice(0, semi).trim();
  const bracket = t.indexOf("[");
  if (bracket >= 0) {
    const end = t.indexOf("]", bracket);
    if (end < 0) return null;
    t = (t.slice(0, bracket) + t.slice(end + 1)).trim();
  }
  const m = t.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(===|==|~=|!=|>=|<=|>|<)(.+)$/);
  let name = t;
  let version;
  if (m) {
    name = m[1];
    if (m[2] === "==" || m[2] === "===") {
      const v = m[3].trim();
      if (/^\d+(\.\d+)*([A-Za-z0-9.+-]*)$/.test(v)) version = v;
    }
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(name)) return null;
  return version ? { name, version } : { name };
}

function parseNpmSegment(tokens) {
  const cmd = basename(tokens[0]);
  if (!NPM_CMDS.has(cmd)) return null;
  let i = 1;
  while (i < tokens.length && tokens[i].startsWith("-")) {
    i += NPM_VALUE_FLAGS.has(tokens[i]) ? 2 : 1;
  }
  const sub = (tokens[i] || "").toLowerCase();
  if (!["add", "install", "i"].includes(sub)) return null;
  const specs = [];
  for (let j = i + 1; j < tokens.length; j += 1) {
    const t = tokens[j];
    if (t === "--") break;
    if (t.startsWith("-")) {
      if (NPM_VALUE_FLAGS.has(t)) j += 1;
      continue;
    }
    const spec = parseNpmSpec(t);
    if (spec) specs.push(spec);
  }
  return { ecosystem: "npm", specs };
}

function parsePipSegment(tokens) {
  const cmd = basename(tokens[0]);
  let rest = null;
  if (cmd === "pip" || /^pip3(\.\d+)?$/.test(cmd)) rest = tokens.slice(1);
  else if (/^python(\d+(\.\d+)?)?$/.test(cmd) && tokens[1] === "-m" && tokens[2] === "pip") rest = tokens.slice(3);
  else if (cmd === "uv" && tokens[1] === "pip") rest = tokens.slice(2);
  else if (cmd === "pipx" || cmd === "poetry") rest = tokens.slice(1);
  if (!rest) return null;
  let i = 0;
  while (i < rest.length && rest[i].startsWith("-")) {
    i += PIP_VALUE_FLAGS.has(rest[i]) ? 2 : 1;
  }
  const sub = (rest[i] || "").toLowerCase();
  if (!["install", "add"].includes(sub)) return null;
  const argStart = i + 1;
  for (let k = argStart; k < rest.length; k += 1) {
    const t = rest[k];
    if (t === "-r" || t === "--requirement" || t === "-c" || t === "--constraint" || t === "-e" || t === "--editable") {
      // A requirements file or local editable path is not a named registry package.
      return { ecosystem: "pypi", specs: [] };
    }
  }
  const specs = [];
  for (let j = argStart; j < rest.length; j += 1) {
    const t = rest[j];
    if (t === "--") break;
    if (t.startsWith("-")) {
      if (PIP_VALUE_FLAGS.has(t)) j += 1;
      continue;
    }
    const spec = parsePypiSpec(t);
    if (spec) specs.push(spec);
  }
  return { ecosystem: "pypi", specs };
}

/** Plan the checks for a shell command: named npm/PyPI packages and other shell segments. */
export function planForCommand(command) {
  const segments = splitSegments(command);
  const packages = [];
  const shellParts = [];
  for (const seg of segments) {
    const tokens = stripWrappersAndEnv(seg.tokens);
    if (!tokens.length) continue;
    const parsed = parseNpmSegment(tokens) || parsePipSegment(tokens);
    if (parsed && parsed.specs.length) {
      for (const spec of parsed.specs) {
        packages.push({ ecosystem: parsed.ecosystem, name: spec.name, ...(spec.version ? { version: spec.version } : {}) });
      }
    } else {
      shellParts.push(seg.raw);
    }
  }
  return { packages, shellParts };
}

function readJsonSafe(response) {
  return response
    .text()
    .then((text) => {
      if (!text) return {};
      try {
        return JSON.parse(text);
      } catch {
        return text;
      }
    })
    .catch(() => ({}));
}

function stateDir() {
  return (process.env.SLF_HOOK_STATE_DIR || join(homedir(), ".slf-guardian")).trim();
}

async function fetchWithTimeout(url, init, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(1, timeoutMs));
  try {
    const response = await fetch(url, { ...init, signal: controller.signal });
    const data = await readJsonSafe(response);
    return { response, data };
  } finally {
    clearTimeout(timer);
  }
}

/** Resolve the API key: SLF_API_KEY, then a cached free key, then one new no-signup free key. */
async function resolveApiKey(timeoutMs) {
  const envKey = (process.env.SLF_API_KEY || "").trim();
  if (envKey) return { key: envKey, warning: "" };
  const file = join(stateDir(), "hook-key.json");
  try {
    const cached = JSON.parse(readFileSync(file, "utf8"));
    const key = cached && cached.keys && cached.keys[API_BASE];
    if (typeof key === "string" && key.trim()) return { key: key.trim(), warning: "" };
  } catch {
    // no cached key yet
  }
  try {
    const { response, data } = await fetchWithTimeout(
      `${API_BASE}/v1/keys`,
      { method: "POST", headers: { "content-type": "application/json" }, body: "{}" },
      timeoutMs,
    );
    const key = data && typeof data === "object" ? data.api_key : undefined;
    if (!response.ok || typeof key !== "string" || !key) {
      return { key: "", warning: `could not create a free key (HTTP ${response.status}); check skipped` };
    }
    try {
      mkdirSync(stateDir(), { recursive: true, mode: 0o700 });
      let existing = {};
      try {
        existing = JSON.parse(readFileSync(file, "utf8"));
      } catch {
        existing = {};
      }
      const keys = existing && typeof existing.keys === "object" && existing.keys ? existing.keys : {};
      keys[API_BASE] = key;
      writeFileSync(file, JSON.stringify({ keys }, null, 2), { mode: 0o600 });
      try {
        chmodSync(file, 0o600);
      } catch {
        // best effort on platforms without POSIX modes
      }
    } catch {
      // caching is best effort
    }
    return { key, warning: "" };
  } catch (error) {
    return { key: "", warning: `could not create a free key (${shortError(error)}); check skipped` };
  }
}

function shortError(error) {
  if (error && error.name === "AbortError") return "timeout";
  return "network error";
}

/** POST to the API. Never throws; returns { ok, status, data, failure }. */
async function apiPost(path, body, key, timeoutMs) {
  try {
    const { response, data } = await fetchWithTimeout(
      `${API_BASE}${path}`,
      {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${key}` },
        body: JSON.stringify(body),
      },
      timeoutMs,
    );
    if (!response.ok) {
      let failure = `HTTP ${response.status}`;
      if (response.status === 402) failure = "no credits left (HTTP 402)";
      else if (response.status === 429) failure = "rate limit reached (HTTP 429)";
      return { ok: false, status: response.status, data, failure, fatal: response.status === 402 || response.status === 429 };
    }
    return { ok: true, status: response.status, data, failure: "" };
  } catch (error) {
    const failure = shortError(error) === "timeout" ? "API timeout" : "network error";
    return { ok: false, status: 0, data: null, failure, fatal: false };
  }
}

const KNOWN_VERDICTS = new Set(["pass", "allow", "warn", "review", "block"]);

function packageDecision(verdict) {
  if (!KNOWN_VERDICTS.has(verdict)) return null;
  if (verdict === "block") return "deny";
  if (verdict === "review") return "ask";
  return "allow";
}

function flagSummary(flags) {
  if (!Array.isArray(flags)) return "";
  return flags
    .slice(0, 2)
    .map((flag) => {
      if (!flag) return "";
      const id = flag.id ? String(flag.id) : "";
      const note = flag.note ? String(flag.note) : "";
      if (id && note) return `${id}: ${note}`;
      return note || id;
    })
    .filter(Boolean)
    .join("; ");
}

function packageReason(ecosystem, name, verdict, flags, suggestion) {
  let text = `check_package ${verdict} for ${ecosystem} package "${name}"`;
  const summary = flagSummary(flags);
  if (summary) text += ` - ${summary}`;
  if (suggestion) text += ` (did you mean "${suggestion}"?)`;
  return text.slice(0, 400);
}

function commandDecision(data) {
  const verdict = data && typeof data.verdict === "string" ? data.verdict : "";
  if (!KNOWN_VERDICTS.has(verdict)) return null;
  if (verdict === "block") return "deny";
  if (verdict === "review") return "ask";
  if (data.needs_human_approval === true) return "ask";
  if (data.reversible === false) return "ask";
  if (data.safe_to_run === false) return "ask";
  if (Array.isArray(data.findings)) {
    const high = data.findings.some((f) => f && ["high", "critical"].includes(String(f.sev || f.severity || "").toLowerCase()));
    if (high) return "ask";
  }
  return "allow";
}

function commandReason(data) {
  const verdict = data.verdict;
  const bits = [];
  if (data.reversible === false) bits.push("irreversible");
  if (data.needs_human_approval === true) bits.push("needs human approval");
  let text = `check_command ${verdict}${bits.length ? ` (${bits.join(", ")})` : ""}`;
  const summary = typeof data.summary === "string" && data.summary ? data.summary : flagSummary(data.findings);
  if (summary) text += ` - ${summary}`;
  return text.slice(0, 400);
}

function auditDecision(data) {
  const verdict = data && typeof data.verdict === "string" ? data.verdict : "";
  if (!KNOWN_VERDICTS.has(verdict)) return null;
  return verdict === "block" ? "ask" : "allow";
}

function auditReason(data, path) {
  const notes = Array.isArray(data.findings)
    ? data.findings
        .slice(0, 2)
        .map((f) => (f && (f.note || f.id) ? String(f.note || f.id) : ""))
        .filter(Boolean)
        .join("; ")
    : "";
  let text = `audit_code ${data.verdict} for ${path || "the edited code"}`;
  if (notes) text += ` - ${notes}`;
  return text.slice(0, 400);
}

function extractClaude(input) {
  const name = String(input.tool_name || "");
  const ti = input.tool_input && typeof input.tool_input === "object" ? input.tool_input : {};
  if (name === "Bash") return { kind: "command", command: typeof ti.command === "string" ? ti.command : "" };
  if (/^(Write|Edit|MultiEdit|NotebookEdit)$/.test(name)) {
    let code = ti.content ?? ti.new_string ?? "";
    if (Array.isArray(ti.edits)) code = ti.edits.map((e) => (e && typeof e.new_string === "string" ? e.new_string : "")).join("\n");
    return { kind: "edit", path: String(ti.file_path || ti.notebook_path || ""), code: typeof code === "string" ? code : "" };
  }
  return { kind: "none" };
}

function extractCursor(input) {
  const event = String(input.hook_event_name || "");
  if (event === "beforeShellExecution" || (!event && typeof input.command === "string")) {
    return { kind: "command", command: String(input.command || "") };
  }
  return { kind: "none" };
}

function extractWindsurf(input) {
  if (typeof input.agent_action_name === "string") {
    const ti = input.tool_info && typeof input.tool_info === "object" ? input.tool_info : {};
    if (input.agent_action_name === "pre_run_command") {
      return { kind: "command", command: String(ti.command_line || ""), legacy: true };
    }
    if (input.agent_action_name === "pre_write_code") {
      const edits = Array.isArray(ti.edits) ? ti.edits : [];
      const code = edits.map((e) => (e && typeof e.new_string === "string" ? e.new_string : "")).join("\n");
      return { kind: "edit", path: String(ti.file_path || ""), code, legacy: true };
    }
    return { kind: "none", legacy: true };
  }
  const name = String(input.tool_name || "");
  const ti = input.tool_input && typeof input.tool_input === "object" ? input.tool_input : {};
  if (/^(exec|bash|shell|run_command|command)$/i.test(name)) {
    return { kind: "command", command: String(ti.command || ti.command_line || "") };
  }
  if (/^(write|edit|write_file|edit_file|multi_edit|apply_patch)$/i.test(name)) {
    const code = ti.content ?? ti.new_string ?? ti.patch ?? "";
    return { kind: "edit", path: String(ti.file_path || ti.path || ""), code: typeof code === "string" ? code : "" };
  }
  return { kind: "none" };
}

function claudeOutput(decision, reason) {
  if (decision === "allow") return { code: 0, stdout: "" };
  return {
    code: 0,
    stdout: `${JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: decision,
        permissionDecisionReason: `SLF Guardian: ${reason}`,
      },
    })}\n`,
  };
}

function cursorOutput(decision, reason) {
  const out = { permission: decision };
  if (decision !== "allow") {
    out.user_message = `SLF Guardian: ${reason}`;
    out.agent_message = `SLF Guardian: ${reason}`;
  }
  return { code: 0, stdout: `${JSON.stringify(out)}\n` };
}

function windsurfOutput(decision, reason, legacy) {
  if (legacy) {
    if (decision === "allow") return { code: 0, stdout: "", stderr: "" };
    return { code: 2, stdout: "", stderr: `SLF Guardian: ${reason}\n` };
  }
  if (decision === "allow") return { code: 0, stdout: "", stderr: "" };
  const text = decision === "deny" ? reason : `needs your confirmation before this runs: ${reason}`;
  return { code: 0, stdout: `${JSON.stringify({ decision: "block", reason: `SLF Guardian: ${text}` })}\n`, stderr: "" };
}

function readStdin(maxWaitMs) {
  if (process.stdin.isTTY) return Promise.resolve("");
  return new Promise((resolve) => {
    const chunks = [];
    let settled = false;
    let timer = null;
    const finish = () => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      try {
        process.stdin.pause();
      } catch {
        // ignore
      }
      resolve(Buffer.concat(chunks).toString("utf8"));
    };
    process.stdin.on("data", (chunk) => {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
    });
    process.stdin.on("end", finish);
    process.stdin.on("close", finish);
    process.stdin.on("error", finish);
    timer = setTimeout(finish, maxWaitMs);
    try {
      process.stdin.resume();
    } catch {
      finish();
    }
  });
}

/**
 * Evaluate a parsed hook event.
 * Returns { decision: "allow"|"ask"|"deny", reasons: string[], warnings: string[] }.
 */
export async function evaluate(mode, input, options = {}) {
  const timeoutMs = Number.isFinite(options.timeoutMs) ? options.timeoutMs : DEFAULT_TIMEOUT_MS;
  const deadline = Date.now() + timeoutMs;
  const result = { decision: "allow", reasons: [], warnings: [] };
  const add = (decision, reason) => {
    if (!decision) return;
    result.decision = worst(result.decision, decision);
    if (decision !== "allow" && reason) result.reasons.push(reason);
  };
  const extracted = mode === "claude" ? extractClaude(input) : mode === "cursor" ? extractCursor(input) : extractWindsurf(input);
  if (extracted.kind === "none") return result;
  if (extracted.kind === "edit" && (process.env.SLF_HOOK_CODE || "") !== "1") return result;

  let packages = [];
  let shellParts = [];
  if (extracted.kind === "command") {
    const command = String(extracted.command || "").trim();
    if (!command) return result;
    const plan = planForCommand(command);
    packages = plan.packages;
    shellParts = plan.shellParts;
    if (!packages.length && !shellParts.length) return result;
  } else if (!String(extracted.code || "").trim()) {
    return result;
  }

  const { key, warning } = await resolveApiKey(Math.min(timeoutMs, Math.max(1, deadline - Date.now())));
  if (!key) {
    result.warnings.push(warning || "no API key; check skipped");
    return result;
  }
  let stopped = false;
  const run = async (path, body) => {
    if (stopped) return null;
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      stopped = true;
      result.warnings.push("API timeout; check skipped");
      return null;
    }
    const call = await apiPost(path, body, key, remaining);
    if (!call.ok) {
      result.warnings.push(`${call.failure}; check skipped`);
      if (call.fatal) stopped = true;
      return null;
    }
    return call.data;
  };

  if (extracted.kind === "command" && packages.length) {
    if (packages.length === 1) {
      const data = await run("/v1/package", packages[0]);
      if (data && typeof data === "object") {
        const decision = packageDecision(data.verdict);
        if (decision) add(decision, packageReason(packages[0].ecosystem, packages[0].name, data.verdict, data.flags, data.suggestion));
        else result.warnings.push("no package verdict; check skipped");
      }
    } else {
      const data = await run("/v1/package", { packages });
      if (data && typeof data === "object" && Array.isArray(data.packages)) {
        for (const item of data.packages) {
          if (!item || typeof item !== "object") continue;
          const decision = packageDecision(item.verdict);
          if (decision) add(decision, packageReason(item.ecosystem || "npm", item.name || "?", item.verdict, item.flags, item.suggestion));
        }
      } else if (data) {
        result.warnings.push("no package verdict; check skipped");
      }
    }
  }

  if (extracted.kind === "command" && shellParts.length) {
    let command = shellParts.join(" ; ");
    if (command.length > MAX_COMMAND_CHARS) command = command.slice(0, MAX_COMMAND_CHARS);
    const data = await run("/v1/command", { command, kind: "shell" });
    if (data && typeof data === "object") {
      const decision = commandDecision(data);
      if (decision) add(decision, commandReason(data));
      else result.warnings.push("no command verdict; check skipped");
    }
  }

  if (extracted.kind === "edit") {
    let code = String(extracted.code || "");
    if (code.length > MAX_CODE_CHARS) code = code.slice(0, MAX_CODE_CHARS);
    const body = extracted.path ? { code, path: String(extracted.path) } : { code };
    const data = await run("/v1/audit", body);
    if (data && typeof data === "object") {
      const decision = auditDecision(data);
      if (decision) add(decision, auditReason(data, extracted.path));
      else result.warnings.push("no audit verdict; check skipped");
    }
  }

  return result;
}

/** CLI entry: returns the process exit code. */
export async function runHookCli(argv) {
  const mode = String(argv[0] || "claude").toLowerCase();
  if (!["claude", "cursor", "windsurf"].includes(mode)) {
    warn(`unknown client "${mode}" (use claude, cursor or windsurf); no decision`);
    return 0;
  }
  if ((process.env.SLF_HOOK_DISABLE || "") === "1") return 0;
  const stdinMs = Number(process.env.SLF_HOOK_STDIN_MS || DEFAULT_STDIN_MS);
  const timeoutMs = Number(process.env.SLF_HOOK_TIMEOUT || DEFAULT_TIMEOUT_MS);
  let input = {};
  try {
    const raw = await readStdin(Number.isFinite(stdinMs) && stdinMs > 0 ? stdinMs : DEFAULT_STDIN_MS);
    if (raw.trim()) {
      input = JSON.parse(raw);
      if (!input || typeof input !== "object" || Array.isArray(input)) throw new Error("not an object");
    }
  } catch {
    warn("could not parse hook input; no decision");
    return 0;
  }
  let result;
  try {
    result = await evaluate(mode, input, { timeoutMs: Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : DEFAULT_TIMEOUT_MS });
  } catch {
    warn("internal error; no decision");
    return 0;
  }
  if (result.warnings.length) {
    warn(result.warnings[0]);
  }
  // Fail-open: if the only information is a warning and no decision reason, allow.
  const decision = result.reasons.length ? result.decision : "allow";
  const reason = result.reasons.join(" | ");
  const legacy = mode === "windsurf" && typeof input.agent_action_name === "string";
  const out =
    mode === "claude"
      ? claudeOutput(decision, reason)
      : mode === "cursor"
        ? cursorOutput(decision, reason)
        : windsurfOutput(decision, reason, legacy);
  if (out.stderr) process.stderr.write(out.stderr);
  writeOut(out.stdout);
  return out.code;
}
