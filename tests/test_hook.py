import json
import os
import stat
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "npm" / "bin" / "slf-guardian-mcp.js"
TIMEOUT_MS = 2500


class HookResult(SimpleNamespace):
    def paths(self):
        return [call["path"] for call in self.calls]

    def body_for(self, path, index=0):
        matches = [call for call in self.calls if call["path"] == path]
        return matches[index]["body"]


class MockApi:
    """Small local HTTP server that records requests and returns scripted responses."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []
        self.lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("content-length") or 0)
                raw_body = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw_body or b"{}")
                except ValueError:
                    body = {"_raw": raw_body.decode("utf-8", "replace")}
                path = self.path
                with outer.lock:
                    outer.calls.append(
                        {
                            "path": path,
                            "body": body,
                            "auth": self.headers.get("authorization", ""),
                        }
                    )
                    route = outer.routes.get(path)
                if route is None:
                    status, payload = 404, {"error": "not found"}
                elif callable(route):
                    status, payload = route(body, self.headers)
                else:
                    status, payload = route
                if isinstance(payload, str):
                    raw = payload.encode("utf-8")
                else:
                    raw = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                try:
                    self.wfile.write(raw)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    @property
    def base(self):
        return "http://127.0.0.1:%d" % self.server.server_address[1]

    def paths(self):
        return [call["path"] for call in self.calls]

    def body_for(self, path, index=0):
        matches = [call for call in self.calls if call["path"] == path]
        return matches[index]["body"]


def pkg(verdict="pass", **extra):
    body = {
        "name": "lodash",
        "ecosystem": "npm",
        "verdict": verdict,
        "safe_to_install": verdict in ("pass", "warn"),
        "flags": [],
        "advisories": [],
        "facts": {},
    }
    if verdict in ("block", "review"):
        body["safe_to_install"] = False
    body.update(extra)
    return body


def cmd(verdict="pass", reversible=True, safe=True, needs=False, summary="low risk", findings=None):
    return {
        "verdict": verdict,
        "reversible": reversible,
        "safe_to_run": safe,
        "needs_human_approval": needs,
        "summary": summary,
        "findings": findings or [],
        "context": [],
    }


def audit(verdict="block"):
    return {
        "verdict": verdict,
        "safe_to_deliver": verdict in ("pass", "warn"),
        "findings": [
            {"sev": "critical", "id": "exec_remote", "note": "downloads and runs a script", "path": "app.py", "line": 3}
        ],
        "counts": {"critical": 1 if verdict == "block" else 0},
        "packages": [],
    }


def _invoke(client, payload, api, env, state_dir, api_key):
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    before = len(api.calls)
    full_env = {k: v for k, v in os.environ.items() if not k.startswith("SLF_")}
    full_env["SLF_API_BASE"] = api.base
    full_env["SLF_HOOK_TIMEOUT"] = str(TIMEOUT_MS)
    full_env["SLF_HOOK_STDIN_MS"] = "1000"
    if state_dir is not None:
        full_env["SLF_HOOK_STATE_DIR"] = str(state_dir)
    if api_key is not None:
        full_env["SLF_API_KEY"] = api_key
    if env:
        full_env.update(env)
    proc = subprocess.run(
        ["node", str(CLI), "hook", client],
        input=raw,
        text=True,
        capture_output=True,
        env=full_env,
        timeout=20,
        check=False,
    )
    return HookResult(rc=proc.returncode, out=proc.stdout, err=proc.stderr, calls=list(api.calls[before:]))


def run_hook(client, payload, routes, env=None, state_dir=None, api_key="slf_hook_test", api=None):
    if api is not None:
        return _invoke(client, payload, api, env, state_dir, api_key)
    with MockApi(routes) as local_api:
        return _invoke(client, payload, local_api, env, state_dir, api_key)


def claude_bash(command):
    return {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}}


def claude_json(result):
    return json.loads(result.out)


def test_claude_allow_prints_nothing_and_calls_check_package(tmp_path):
    result = run_hook("claude", claude_bash("npm install lodash"), {"/v1/package": (200, pkg("pass"))}, state_dir=tmp_path)
    assert result.rc == 0
    assert result.out == ""
    assert result.err == ""
    assert result.paths() == ["/v1/package"]
    assert result.calls[0]["body"] == {"ecosystem": "npm", "name": "lodash"}
    assert result.calls[0]["auth"] == "Bearer slf_hook_test"


def test_claude_block_denies_with_reason(tmp_path):
    routes = {
        "/v1/package": (
            200,
            pkg(
                "block",
                name="reqeusts",
                flags=[{"sev": "critical", "id": "slopsquat", "note": "package name does not exist"}],
                suggestion="requests",
            ),
        )
    }
    result = run_hook("claude", claude_bash("npm install reqeusts"), routes, state_dir=tmp_path)
    assert result.rc == 0
    data = claude_json(result)
    out = data["hookSpecificOutput"]
    assert out["hookEventName"] == "PreToolUse"
    assert out["permissionDecision"] == "deny"
    assert "check_package block" in out["permissionDecisionReason"]
    assert "reqeusts" in out["permissionDecisionReason"]
    assert "slopsquat" in out["permissionDecisionReason"]
    assert "requests" in out["permissionDecisionReason"]


def test_claude_review_asks_and_warn_allows(tmp_path):
    review = run_hook("claude", claude_bash("npm install flatmap-stream"), {"/v1/package": (200, pkg("review"))}, state_dir=tmp_path)
    assert claude_json(review)["hookSpecificOutput"]["permissionDecision"] == "ask"
    warn = run_hook("claude", claude_bash("npm install lodash"), {"/v1/package": (200, pkg("warn"))}, state_dir=tmp_path)
    assert warn.out == ""
    assert warn.rc == 0


@pytest.mark.parametrize(
    "command,expected",
    [
        ("npm install lodash", {"ecosystem": "npm", "name": "lodash"}),
        ("npm i -D lodash@4.17.21", {"ecosystem": "npm", "name": "lodash", "version": "4.17.21"}),
        ("npm install --save-dev @types/node@22.0.0", {"ecosystem": "npm", "name": "@types/node", "version": "22.0.0"}),
        ("npm install -g lodash", {"ecosystem": "npm", "name": "lodash"}),
        ("sudo npm install lodash", {"ecosystem": "npm", "name": "lodash"}),
        ("pnpm add @scope/pkg@1.2.3", {"ecosystem": "npm", "name": "@scope/pkg", "version": "1.2.3"}),
        ("yarn add left-pad", {"ecosystem": "npm", "name": "left-pad"}),
        ("bun add zod", {"ecosystem": "npm", "name": "zod"}),
        ("npm install --registry https://registry.npmjs.org lodash", {"ecosystem": "npm", "name": "lodash"}),
        ("pip install requests==2.31.0", {"ecosystem": "pypi", "name": "requests", "version": "2.31.0"}),
        ("pip3 install 'requests[security]>=2.0'", {"ecosystem": "pypi", "name": "requests"}),
        ("uv pip install flask", {"ecosystem": "pypi", "name": "flask"}),
        ("poetry add httpx", {"ecosystem": "pypi", "name": "httpx"}),
        ("pipx install ruff", {"ecosystem": "pypi", "name": "ruff"}),
        ("python -m pip install numpy", {"ecosystem": "pypi", "name": "numpy"}),
        ("python3 -m pip install 'pandas~=2.1'", {"ecosystem": "pypi", "name": "pandas"}),
        ("FOO=bar pip install flask", {"ecosystem": "pypi", "name": "flask"}),
    ],
)
def test_package_install_syntaxes_map_to_check_package(tmp_path, command, expected):
    result = run_hook("claude", claude_bash(command), {"/v1/package": (200, pkg("pass", **expected))}, state_dir=tmp_path)
    assert result.rc == 0
    assert result.paths() == ["/v1/package"]
    assert result.calls[0]["body"] == expected


@pytest.mark.parametrize(
    "command",
    [
        "go get github.com/foo/bar",
        "cargo add serde",
        "gem install rails",
        "pip install -r requirements.txt",
        "pip install .",
        "npm install",
        "echo hello",
    ],
)
def test_other_commands_map_to_check_command(tmp_path, command):
    result = run_hook("claude", claude_bash(command), {"/v1/command": (200, cmd("pass"))}, state_dir=tmp_path)
    assert result.rc == 0
    assert result.paths() == ["/v1/command"]
    assert result.calls[0]["body"] == {"command": command, "kind": "shell"}


def test_multiple_packages_use_one_batch_call(tmp_path):
    batch = {
        "checked": 2,
        "safe_to_install": False,
        "block": ["badpkg"],
        "review": [],
        "packages": [
            {"name": "a", "ecosystem": "npm", "verdict": "pass", "flags": []},
            {"name": "badpkg", "ecosystem": "npm", "verdict": "block", "flags": [{"sev": "critical", "id": "typosquat", "note": "near a popular package"}]},
        ],
    }
    result = run_hook("claude", claude_bash("yarn add a badpkg"), {"/v1/package": (200, batch)}, state_dir=tmp_path)
    assert result.paths() == ["/v1/package"]
    assert result.calls[0]["body"] == {"packages": [{"ecosystem": "npm", "name": "a"}, {"ecosystem": "npm", "name": "badpkg"}]}
    out = claude_json(result)["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny"
    assert "badpkg" in out["permissionDecisionReason"]


def test_install_and_command_in_one_line_checks_both(tmp_path):
    routes = {"/v1/package": (200, pkg("pass")), "/v1/command": (200, cmd("block", reversible=False, safe=False, summary="recursive delete"))}
    result = run_hook("claude", claude_bash("npm install lodash && rm -rf /"), routes, state_dir=tmp_path)
    assert result.paths() == ["/v1/package", "/v1/command"]
    assert result.calls[1]["body"]["command"] == "rm -rf /"
    assert claude_json(result)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_quotes_and_pipes_are_split_safely(tmp_path):
    result = run_hook("claude", claude_bash('echo "a | b" | sh'), {"/v1/command": (200, cmd("pass"))}, state_dir=tmp_path)
    assert result.paths() == ["/v1/command"]
    assert result.calls[0]["body"]["command"] == 'echo "a | b" ; sh'
    single = run_hook("claude", claude_bash("printf 'x && y'"), {"/v1/command": (200, cmd("pass"))}, state_dir=tmp_path)
    assert single.calls[0]["body"]["command"] == "printf 'x && y'"


@pytest.mark.parametrize(
    "response,decision",
    [
        (cmd("block", reversible=False, safe=False, summary="wipe disk"), "deny"),
        (cmd("review", reversible=False, safe=False, summary="force push"), "ask"),
        (cmd("warn", reversible=False, summary="hard reset"), "ask"),
        (cmd("warn", needs=True, summary="needs approval"), "ask"),
        (cmd("warn", findings=[{"sev": "critical", "id": "x", "note": "danger"}]), "ask"),
        (cmd("pass"), None),
    ],
)
def test_command_verdict_mapping(tmp_path, response, decision):
    result = run_hook("claude", claude_bash("some-tool --flag"), {"/v1/command": (200, response)}, state_dir=tmp_path)
    assert result.rc == 0
    if decision is None:
        assert result.out == ""
    else:
        out = claude_json(result)["hookSpecificOutput"]
        assert out["permissionDecision"] == decision
        assert out["permissionDecisionReason"].startswith("SLF Guardian: check_command")


def test_cursor_before_shell_execution_outputs_permission(tmp_path):
    payload = {"hook_event_name": "beforeShellExecution", "command": "npm install reqeusts", "cwd": "/tmp", "sandbox": False}
    deny = run_hook("cursor", payload, {"/v1/package": (200, pkg("block", name="reqeusts"))}, state_dir=tmp_path)
    data = json.loads(deny.out)
    assert data["permission"] == "deny"
    assert "SLF Guardian" in data["user_message"]
    assert "SLF Guardian" in data["agent_message"]
    ask = run_hook("cursor", payload, {"/v1/package": (200, pkg("review", name="reqeusts"))}, state_dir=tmp_path)
    assert json.loads(ask.out)["permission"] == "ask"
    allow = run_hook("cursor", payload, {"/v1/package": (200, pkg("pass", name="reqeusts"))}, state_dir=tmp_path)
    assert json.loads(allow.out) == {"permission": "allow"}


def test_windsurf_devin_pretooluse_outputs_block_decision(tmp_path):
    payload = {"hook_event_name": "PreToolUse", "tool_name": "exec", "tool_input": {"command": "npm install reqeusts"}}
    deny = run_hook("windsurf", payload, {"/v1/package": (200, pkg("block", name="reqeusts"))}, state_dir=tmp_path)
    assert deny.rc == 0
    data = json.loads(deny.out)
    assert data["decision"] == "block"
    assert "SLF Guardian" in data["reason"]
    allow = run_hook("windsurf", payload, {"/v1/package": (200, pkg("pass", name="reqeusts"))}, state_dir=tmp_path)
    assert allow.rc == 0
    assert allow.out == ""
    review = run_hook("windsurf", payload, {"/v1/package": (200, pkg("review", name="reqeusts"))}, state_dir=tmp_path)
    data = json.loads(review.out)
    assert data["decision"] == "block"
    assert "confirmation" in data["reason"]


def test_windsurf_legacy_cascade_pre_run_command_blocks_with_exit_2(tmp_path):
    payload = {"agent_action_name": "pre_run_command", "tool_info": {"command_line": "npm install reqeusts", "cwd": "/tmp"}}
    deny = run_hook("windsurf", payload, {"/v1/package": (200, pkg("block", name="reqeusts"))}, state_dir=tmp_path)
    assert deny.rc == 2
    assert "SLF Guardian" in deny.err
    assert deny.out == ""
    allow = run_hook("windsurf", payload, {"/v1/package": (200, pkg("pass", name="reqeusts"))}, state_dir=tmp_path)
    assert allow.rc == 0


def test_timeout_fails_open_with_one_warning(tmp_path):
    def slow(body, headers):
        time.sleep(1.5)
        return 200, pkg("block")

    result = run_hook(
        "claude",
        claude_bash("npm install lodash"),
        {"/v1/package": slow},
        env={"SLF_HOOK_TIMEOUT": "250"},
        state_dir=tmp_path,
    )
    assert result.rc == 0
    assert result.out == ""
    assert result.err.count("\n") == 1
    assert "check skipped" in result.err


@pytest.mark.parametrize("status", [402, 429, 500])
def test_http_errors_fail_open_with_warning(tmp_path, status):
    result = run_hook("claude", claude_bash("npm install lodash"), {"/v1/package": (status, {"error": "nope"})}, state_dir=tmp_path)
    assert result.rc == 0
    assert result.out == ""
    assert "check skipped" in result.err


def test_missing_verdict_fails_open_with_warning(tmp_path):
    result = run_hook("claude", claude_bash("npm install lodash"), {"/v1/package": (200, {"ok": True})}, state_dir=tmp_path)
    assert result.rc == 0
    assert result.out == ""
    assert "check skipped" in result.err


def test_402_stops_follow_up_calls_but_keeps_earlier_deny(tmp_path):
    batch = {
        "checked": 2,
        "safe_to_install": False,
        "block": ["badpkg"],
        "review": [],
        "packages": [
            {"name": "badpkg", "ecosystem": "npm", "verdict": "block", "flags": []},
            {"name": "x", "ecosystem": "npm", "verdict": "pass", "flags": []},
        ],
    }
    routes = {"/v1/package": (200, batch), "/v1/command": (402, {"error": "payment"})}
    result = run_hook("claude", claude_bash("yarn add badpkg x && rm -rf /"), routes, state_dir=tmp_path)
    assert result.paths() == ["/v1/package", "/v1/command"]
    assert claude_json(result)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_disable_env_bypasses_everything(tmp_path):
    result = run_hook(
        "claude",
        claude_bash("npm install lodash"),
        {"/v1/package": (200, pkg("block"))},
        env={"SLF_HOOK_DISABLE": "1"},
        state_dir=tmp_path,
    )
    assert result.rc == 0
    assert result.out == ""
    assert result.calls == []


def test_non_shell_tool_is_ignored(tmp_path):
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": "/tmp/a"}}
    result = run_hook("claude", payload, {"/v1/package": (200, pkg("block"))}, state_dir=tmp_path)
    assert result.rc == 0
    assert result.out == ""
    assert result.calls == []


def test_write_audit_is_off_by_default_and_asks_when_enabled(tmp_path):
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {"file_path": "app.py", "content": "import os\n"}}
    off = run_hook("claude", payload, {"/v1/audit": (200, audit("block"))}, state_dir=tmp_path)
    assert off.calls == []
    assert off.out == ""
    on = run_hook("claude", payload, {"/v1/audit": (200, audit("block"))}, env={"SLF_HOOK_CODE": "1"}, state_dir=tmp_path)
    assert on.paths() == ["/v1/audit"]
    assert on.calls[0]["body"] == {"code": "import os\n", "path": "app.py"}
    out = claude_json(on)["hookSpecificOutput"]
    assert out["permissionDecision"] == "ask"
    assert "audit_code block" in out["permissionDecisionReason"]


def test_edit_tool_audits_new_string_only(tmp_path):
    payload = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Edit",
        "tool_input": {"file_path": "app.py", "old_string": "a", "new_string": "b"},
    }
    result = run_hook("claude", payload, {"/v1/audit": (200, audit("pass"))}, env={"SLF_HOOK_CODE": "1"}, state_dir=tmp_path)
    assert result.calls[0]["body"] == {"code": "b", "path": "app.py"}
    assert result.out == ""


def test_keyless_mode_creates_and_caches_one_free_key(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    key_route = {"/v1/keys": (200, {"api_key": "slf_free_from_hook"}), "/v1/package": (200, pkg("pass"))}
    with MockApi(key_route) as api:
        first = run_hook("claude", claude_bash("npm install lodash"), key_route, state_dir=state, api_key=None, api=api)
        assert first.paths() == ["/v1/keys", "/v1/package"]
        assert first.calls[0]["body"] == {}
        assert first.calls[1]["auth"] == "Bearer slf_free_from_hook"
        key_file = state / "hook-key.json"
        assert key_file.is_file()
        assert "slf_free_from_hook" in json.loads(key_file.read_text())["keys"].values()
        if os.name == "posix":
            assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
        second = run_hook("claude", claude_bash("npm install lodash"), key_route, state_dir=state, api_key=None, api=api)
        assert second.paths() == ["/v1/package"]
        assert second.calls[0]["auth"] == "Bearer slf_free_from_hook"


def test_malformed_stdin_fails_open(tmp_path):
    result = run_hook("claude", "{not json", {"/v1/package": (200, pkg("block"))}, state_dir=tmp_path)
    assert result.rc == 0
    assert result.out == ""
    assert "parse" in result.err
    assert result.calls == []


def test_no_verdict_timeout_never_runs_install(tmp_path):
    # The hook only talks HTTP; it must never spawn a package manager or shell.
    source = (ROOT / "npm" / "bin" / "slf-hook.js").read_text()
    for banned in ("child_process", "execSync", "spawnSync", "exec("):
        assert banned not in source
