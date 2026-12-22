"""Live keyless smoke test for the SLF Guardian hook (not collected by pytest).

Runs `node npm/bin/slf-guardian-mcp.js hook claude` against the production API with no
SLF_API_KEY in the environment. The first call creates one free no-signup key through
POST /v1/keys and caches it under a temporary state dir (deleted afterwards).
No install command is ever executed: the hook only sends JSON to the API.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "npm" / "bin" / "slf-guardian-mcp.js"
STATE = Path(tempfile.mkdtemp(prefix="slf-hook-smoke-"))


def run(command, extra_env=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("SLF_")}
    env["SLF_HOOK_STATE_DIR"] = str(STATE)
    if extra_env:
        env.update(extra_env)
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}}
    proc = subprocess.run(
        ["node", str(CLI), "hook", "claude"],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        env=env,
        timeout=30,
        check=False,
    )
    decision = "allow"
    reason = ""
    if proc.stdout.strip():
        out = json.loads(proc.stdout)["hookSpecificOutput"]
        decision = out["permissionDecision"]
        reason = out["permissionDecisionReason"]
    return proc.returncode, decision, reason, proc.stderr.strip()


def main():
    cases = [
        ("npm install lodash", "allow"),
        ("npm install reqeusts", "deny"),
        ("npm install flatmap-stream@0.1.1", "ask"),
        ("pip install requests==2.31.0", "ask"),
        ("rm -rf /", "deny"),
    ]
    ok = True
    try:
        for command, expected in cases:
            rc, decision, reason, err = run(command)
            status = "OK" if (rc == 0 and decision == expected) else "DIFF"
            if status != "OK":
                ok = False
            print(f"{status} rc={rc} {command!r} -> {decision} (expected {expected})")
            if reason:
                print(f"     reason: {reason[:220]}")
            if err:
                print(f"     stderr: {err[:200]}")
        key_file = STATE / "hook-key.json"
        print("free key cached:", key_file.is_file(), "mode:", oct(key_file.stat().st_mode & 0o777) if key_file.is_file() else "-")
    finally:
        shutil.rmtree(STATE, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
