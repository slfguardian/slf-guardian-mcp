"""2.2.5: keyless first calls (automatic free key) for the stdio server."""
import io

import slf_guardian_mcp.server as server

AUDIT_OK = b'{"ok":true,"verdict":"pass","safe_to_deliver":true,"findings":[]}'


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()


class FakeOpener:
    def __init__(self, seen):
        self.seen = seen

    def open(self, req, *_args, **_kwargs):
        self.seen["auth"] = req.get_header("Authorization")
        self.seen["url"] = req.full_url
        return FakeResponse(AUDIT_OK)


def test_keyless_first_call_requests_free_key_and_uses_bearer(monkeypatch):
    monkeypatch.setattr(server, "API_KEY", "")
    monkeypatch.setattr(server, "API_BASE", "https://slfguardian.com")
    monkeypatch.setattr(server, "TIMEOUT", "10")
    monkeypatch.delenv("SLF_X402_AUTO_PAY", raising=False)
    asked = {"n": 0}

    def fake_free_key(timeout):
        asked["n"] += 1
        return "slf_live_free_test_key", None

    seen = {}
    monkeypatch.setattr(server, "_request_free_key", fake_free_key)
    monkeypatch.setattr(server.urllib.request, "build_opener", lambda *_a, **_k: FakeOpener(seen))
    out = server.call_api("/v1/audit", {"code": "x"})
    assert out.get("ok") is True
    assert asked["n"] == 1
    assert seen["auth"] == "Bearer slf_live_free_test_key"
    assert seen["url"] == "https://slfguardian.com/v1/audit"
    assert server.API_KEY == "slf_live_free_test_key"
    server.API_KEY = ""


def test_keyless_free_key_failure_returns_error_without_api_call(monkeypatch):
    monkeypatch.setattr(server, "API_KEY", "")
    monkeypatch.setattr(server, "API_BASE", "https://slfguardian.com")
    monkeypatch.setattr(server, "TIMEOUT", "10")
    monkeypatch.delenv("SLF_X402_AUTO_PAY", raising=False)
    err = {"ok": False, "error": "keyless_limit", "http_status": 429}
    monkeypatch.setattr(server, "_request_free_key", lambda timeout: ("", err))

    def boom(*_a, **_k):
        raise AssertionError("API must not be called without a key")

    monkeypatch.setattr(server.urllib.request, "build_opener", boom)
    assert server.call_api("/v1/audit", {"code": "x"}) == err


def test_api_key_set_skips_free_key_request(monkeypatch):
    monkeypatch.setattr(server, "API_KEY", "test-key")
    monkeypatch.setattr(server, "API_BASE", "https://slfguardian.com")
    monkeypatch.setattr(server, "TIMEOUT", "10")

    def no_free_key(timeout):
        raise AssertionError("free key must not be requested when SLF_API_KEY is set")

    seen = {}
    monkeypatch.setattr(server, "_request_free_key", no_free_key)
    monkeypatch.setattr(server.urllib.request, "build_opener", lambda *_a, **_k: FakeOpener(seen))
    out = server.call_api("/v1/audit", {"code": "x"})
    assert out.get("ok") is True
    assert seen["auth"] == "Bearer test-key"
