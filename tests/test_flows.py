"""
flowrec/tests/test_flows.py
Test cases: login flow, chat flow, token refresh flow.
Run with: python -m pytest flowrec/tests/ -v
Or:       python -m flowrec.tests.test_flows
"""

import json
import time
import sys
import os
import tempfile

# Make sure flowrec is importable from project root
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))

# Override data dir to use temp dir for tests
import flowrec.db.models as _models
_ORIGINAL_DATA_DIR = _models.DATA_DIR
_TEST_DIR = tempfile.mkdtemp(prefix="flowrec_test_")
_models.DATA_DIR = _TEST_DIR
_models.Store.FLOWS_JSON = os.path.join(_TEST_DIR, "flows.json")
_models.Store.TOKENS_JSON = os.path.join(_TEST_DIR, "tokens.json")
_models.Store.GRAPH_JSON = os.path.join(_TEST_DIR, "graph.json")
_models.Store.FLOWS_MD_DIR = os.path.join(_TEST_DIR, "flows")
_models.Store.SESSION_MD = os.path.join(_TEST_DIR, "session.md")

from flowrec.db.models import FlowRecord, TokenRecord, Store
from flowrec.core.filter import should_capture
from flowrec.core.auth import detect_request_auth, detect_response_tokens
from flowrec.core.classifier import classify
from flowrec.core.token_tracker import TokenTracker
from flowrec.core.flow_builder import FlowBuilder
from flowrec.core.exporter import export_curl, export_python
from flowrec.core.parser import safe_json, extract_json_fields


PASS = "\033[92m✓\033[0m"
FAIL = "\033[91m✗\033[0m"
_results = []


def test(name, fn):
    try:
        fn()
        print(f"  {PASS} {name}")
        _results.append((name, True, None))
    except AssertionError as e:
        print(f"  {FAIL} {name}: {e}")
        _results.append((name, False, str(e)))
    except Exception as e:
        print(f"  {FAIL} {name}: EXCEPTION {e}")
        _results.append((name, False, str(e)))


# ─── Filter tests ──────────────────────────────────────────────────────────────

def test_filter():
    print("\n  [Filter Engine]")

    def t_include_post():
        ok, _ = should_capture("POST", "https://api.example.com/chat", {}, "")
        assert ok, "POST should always be captured"

    def t_exclude_static():
        ok, reason = should_capture("GET", "https://app.com/style.css", {}, "")
        assert not ok, f"CSS should be excluded, got: {reason}"

    def t_exclude_analytics():
        ok, _ = should_capture("POST", "https://google-analytics.com/collect", {}, "")
        assert not ok, "Analytics should be excluded"

    def t_include_json_response():
        ok, _ = should_capture("GET", "https://api.example.com/me", {}, "application/json")
        assert ok, "JSON response GET should be included"

    def t_include_api_path():
        ok, _ = should_capture("GET", "https://app.com/api/users", {}, "text/html")
        assert ok, "/api/ path hint should be included"

    def t_exclude_js():
        ok, _ = should_capture("GET", "https://app.com/bundle.js", {}, "")
        assert not ok

    test("POST is always captured", t_include_post)
    test("CSS excluded", t_exclude_static)
    test("Analytics domain excluded", t_exclude_analytics)
    test("JSON response GET included", t_include_json_response)
    test("/api/ path included", t_include_api_path)
    test("JS bundle excluded", t_exclude_js)


# ─── Auth detection tests ──────────────────────────────────────────────────────

def test_auth():
    print("\n  [Auth Detection]")

    def t_bearer():
        info = detect_request_auth({"Authorization": "Bearer eyJhbGciOiJSUzI1NiJ9.abc.def"})
        assert info.auth_type == "BEARER"
        assert info.token_value.startswith("eyJ")

    def t_csrf():
        info = detect_request_auth({"x-csrf-token": "csrf_abc123"})
        assert info.auth_type == "CSRF"
        assert info.csrf_token == "csrf_abc123"

    def t_cookie():
        info = detect_request_auth({"Cookie": "sessionid=abc123; other=val"})
        assert info.auth_type == "COOKIE"

    def t_apikey():
        info = detect_request_auth({"x-api-key": "sk-test-12345"})
        assert info.auth_type == "API_KEY"

    def t_none():
        info = detect_request_auth({"Accept": "application/json"})
        assert info.auth_type == "NONE"
        assert not info.is_authenticated

    def t_response_token():
        body = json.dumps({"access_token": "eyABC.eyDEF.GHI", "token_type": "bearer"})
        found = detect_response_tokens(body, {})
        assert any(t["key"] == "access_token" for t in found)

    test("Bearer token detected", t_bearer)
    test("CSRF token detected", t_csrf)
    test("Cookie auth detected", t_cookie)
    test("API key detected", t_apikey)
    test("No auth → NONE", t_none)
    test("Response token extraction", t_response_token)


# ─── Classifier tests ──────────────────────────────────────────────────────────

def test_classifier():
    print("\n  [Intent Classifier]")

    def t_login_path():
        c = classify("POST", "/login", {"email", "password"}, set())
        assert c.intent == "LOGIN", f"got {c.intent}"
        assert c.confidence == "HIGH"

    def t_token_refresh_path():
        c = classify("POST", "/auth/refresh", set(), set())
        assert c.intent == "TOKEN_REFRESH", f"got {c.intent}"

    def t_chat_path():
        c = classify("POST", "/api/chat", {"message"}, set())
        assert c.intent == "CHAT_SEND", f"got {c.intent}"

    def t_graphql():
        c = classify("POST", "/graphql", {"query"}, set())
        assert c.intent == "GRAPHQL", f"got {c.intent}"

    def t_token_issued_tag():
        c = classify("POST", "/login", {"email", "password"}, {"access_token"})
        assert "TOKEN_ISSUED" in c.tags, f"tags: {c.tags}"

    def t_fallback_get():
        c = classify("GET", "/some/unknown/path", set(), set())
        assert c.intent == "DATA_FETCH"
        assert c.confidence == "LOW"

    def t_payload_login():
        c = classify("POST", "/api/session", {"username", "password"}, set())
        assert c.intent == "LOGIN"

    test("Login path → LOGIN", t_login_path)
    test("Refresh path → TOKEN_REFRESH", t_token_refresh_path)
    test("Chat path → CHAT_SEND", t_chat_path)
    test("GraphQL path → GRAPHQL", t_graphql)
    test("Token in response → tag TOKEN_ISSUED", t_token_issued_tag)
    test("Unknown GET → DATA_FETCH fallback", t_fallback_get)
    test("Payload login fields → LOGIN", t_payload_login)


# ─── Login flow simulation ─────────────────────────────────────────────────────

def test_login_flow():
    print("\n  [Login Flow Simulation]")
    store = Store()

    def t_full_login():
        login_flow = FlowRecord(
            method="POST",
            url="https://app.example.com/api/login",
            path="/api/login",
            host="app.example.com",
            request_headers={"content-type": "application/json"},
            request_body=json.dumps({"email": "user@test.com", "password": "secret"}),
            response_status=200,
            response_body=json.dumps({"access_token": "tok_abc123xyz", "user": {"id": 1}}),
            response_headers={"content-type": "application/json"},
            intent="LOGIN",
            auth_type="NONE",
            tags=["SUCCESS", "TOKEN_ISSUED"],
        )
        store.save_flow(login_flow)

        api_flow = FlowRecord(
            method="GET",
            url="https://app.example.com/api/profile",
            path="/api/profile",
            host="app.example.com",
            request_headers={"Authorization": "Bearer tok_abc123xyz"},
            request_body="",
            response_status=200,
            response_body=json.dumps({"id": 1, "name": "Test User"}),
            response_headers={"content-type": "application/json"},
            intent="PROFILE_GET",
            auth_type="BEARER",
            auth_token="tok_abc123xyz",
            tags=["SUCCESS"],
        )
        store.save_flow(api_flow)

        # Verify persistence
        loaded = store.get_flow(login_flow.id)
        assert loaded is not None
        assert loaded.intent == "LOGIN"

        flows = store.list_flows()
        assert len(flows) >= 2

    test("Login flow persisted and loaded", t_full_login)
    store.clear_flows()


# ─── Chat flow simulation ──────────────────────────────────────────────────────

def test_chat_flow():
    print("\n  [Chat Flow Simulation]")
    store = Store()

    def t_chat_sequence():
        token = "Bearer eyJhbGciOiJSUzI1NiJ9.chat_token.sig"

        chat1 = FlowRecord(
            method="POST",
            url="https://chat.example.com/api/chat",
            path="/api/chat",
            host="chat.example.com",
            request_headers={"Authorization": token, "content-type": "application/json"},
            request_body=json.dumps({"message": "Hello!", "conversation_id": "conv_001"}),
            response_status=200,
            response_body=json.dumps({"reply": "Hi there!", "conversation_id": "conv_001"}),
            response_headers={"content-type": "application/json"},
            intent="CHAT_SEND",
            auth_type="BEARER",
            tags=["SUCCESS"],
        )
        store.save_flow(chat1)

        chat2 = FlowRecord(
            method="POST",
            url="https://chat.example.com/api/chat",
            path="/api/chat",
            host="chat.example.com",
            request_headers={"Authorization": token, "content-type": "application/json"},
            request_body=json.dumps({"message": "How are you?", "conversation_id": "conv_001"}),
            response_status=200,
            response_body=json.dumps({"reply": "I'm fine!", "conversation_id": "conv_001"}),
            response_headers={"content-type": "application/json"},
            intent="CHAT_SEND",
            auth_type="BEARER",
            tags=["SUCCESS"],
        )
        store.save_flow(chat2)

        # Build graph — should link by shared conversation_id
        builder = FlowBuilder(store)
        nodes, edges = builder.correlate_all()
        edge_reasons = [e["reason"] for e in edges]
        assert "shared_conversation_id" in edge_reasons, f"Expected shared_conversation_id edge, got: {edge_reasons}"

    test("Chat flow graph edge by conversation_id", t_chat_sequence)
    store.clear_flows()


# ─── Token refresh flow ────────────────────────────────────────────────────────

def test_refresh_flow():
    print("\n  [Token Refresh Flow Simulation]")
    store = Store()

    def t_refresh_detection():
        base_ts = time.time()

        # 401 response
        api_fail = FlowRecord(
            timestamp=base_ts,
            method="GET",
            url="https://api.example.com/data",
            path="/data",
            host="api.example.com",
            request_headers={"Authorization": "Bearer expired_token"},
            request_body="",
            response_status=401,
            response_body=json.dumps({"error": "token_expired"}),
            response_headers={"content-type": "application/json"},
            intent="DATA_FETCH",
            auth_type="BEARER",
            tags=["UNAUTHORIZED"],
        )
        store.save_flow(api_fail)

        # refresh request 2s later
        refresh = FlowRecord(
            timestamp=base_ts + 2,
            method="POST",
            url="https://api.example.com/auth/refresh",
            path="/auth/refresh",
            host="api.example.com",
            request_headers={"content-type": "application/json"},
            request_body=json.dumps({"refresh_token": "ref_abc123", "grant_type": "refresh_token"}),
            response_status=200,
            response_body=json.dumps({"access_token": "new_tok_xyz", "expires_in": 3600}),
            response_headers={"content-type": "application/json"},
            intent="TOKEN_REFRESH",
            auth_type="NONE",
            tags=["SUCCESS", "TOKEN_ISSUED"],
        )
        store.save_flow(refresh)

        tracker = TokenTracker(store)
        flows = store.list_flows()
        events = tracker.detect_refresh_flow(flows)
        assert len(events) > 0, "No refresh events detected"
        assert events[0]["trigger_id"] == api_fail.id
        assert events[0]["refresh_id"] == refresh.id

    test("401 → refresh token pattern detected", t_refresh_detection)
    store.clear_flows()


# ─── Export tests ──────────────────────────────────────────────────────────────

def test_export():
    print("\n  [Export Engine]")

    def t_curl_export():
        f = FlowRecord(
            method="POST",
            url="https://api.example.com/login",
            path="/login",
            host="api.example.com",
            request_headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer tok123"
            },
            request_body=json.dumps({"email": "a@b.com"}),
            response_status=200,
            response_body="{}",
            response_headers={},
        )
        result = export_curl(f)
        assert "curl -X POST" in result
        assert "<YOUR_TOKEN>" in result  # masked
        assert "a@b.com" in result

    def t_python_export():
        f = FlowRecord(
            method="POST",
            url="https://api.example.com/chat",
            path="/chat",
            host="api.example.com",
            request_headers={"Content-Type": "application/json"},
            request_body=json.dumps({"message": "hi"}),
            response_status=200,
            response_body="{}",
            response_headers={},
        )
        result = export_python(f)
        assert "import requests" in result
        assert "requests.post" in result
        assert "message" in result

    test("curl export with masked auth", t_curl_export)
    test("Python export", t_python_export)


# ─── Storage tests ─────────────────────────────────────────────────────────────

def test_storage():
    print("\n  [Storage Engine]")

    def t_save_and_load():
        store = Store()
        f = FlowRecord(method="GET", url="https://x.com/test", path="/test", host="x.com")
        store.save_flow(f)
        loaded = store.get_flow(f.id)
        assert loaded is not None
        assert loaded.method == "GET"
        assert loaded.url == "https://x.com/test"

    def t_markdown_written():
        store = Store()
        f = FlowRecord(method="POST", url="https://x.com/api", path="/api", host="x.com",
                       intent="CHAT_SEND")
        store.save_flow(f)
        md_path = os.path.join(_TEST_DIR, "flows", f"{f.id}.md")
        assert os.path.exists(md_path), f"MD file not created: {md_path}"
        content = open(md_path).read()
        assert f"# Flow {f.id}" in content
        assert "CHAT_SEND" in content

    def t_list_and_clear():
        store = Store()
        store.clear_flows()
        f1 = FlowRecord(method="GET", url="https://a.com/", path="/", host="a.com")
        f2 = FlowRecord(method="POST", url="https://b.com/", path="/", host="b.com")
        store.save_flow(f1)
        store.save_flow(f2)
        flows = store.list_flows()
        assert len(flows) == 2
        store.clear_flows()
        assert len(store.list_flows()) == 0

    test("Save and load flow", t_save_and_load)
    test("Markdown file written", t_markdown_written)
    test("List and clear flows", t_list_and_clear)


# ─── Runner ───────────────────────────────────────────────────────────────────

def run_all():
    print("\033[1m\n  flowrec Test Suite\033[0m")
    print("  " + "─" * 50)

    test_filter()
    test_auth()
    test_classifier()
    test_login_flow()
    test_chat_flow()
    test_refresh_flow()
    test_export()
    test_storage()

    total = len(_results)
    passed = sum(1 for _, ok, _ in _results if ok)
    failed = total - passed

    print("\n  " + "─" * 50)
    print(f"\033[1m  Results: {passed}/{total} passed", end="")
    if failed:
        print(f"  \033[91m{failed} failed\033[0m")
    else:
        print("  \033[92m All passed ✓\033[0m")
    print()

    # Cleanup
    import shutil
    shutil.rmtree(_TEST_DIR, ignore_errors=True)

    return failed == 0


if __name__ == "__main__":
    ok = run_all()
    sys.exit(0 if ok else 1)
