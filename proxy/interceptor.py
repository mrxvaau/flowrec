"""
flowrec/proxy/interceptor.py
mitmproxy addon — captures, filters, enriches, and stores API flows.
"""

import time
from urllib.parse import urlparse

from flowrec.core.filter import should_capture
from flowrec.core.parser import decode_body, normalize_headers, extract_json_fields, extract_form_fields, pretty_json
from flowrec.core.auth import detect_request_auth
from flowrec.core.classifier import classify
from flowrec.core.token_tracker import TokenTracker
from flowrec.db.models import FlowRecord, Store


class FlowRecInterceptor:
    """mitmproxy addon for flowrec."""

    def __init__(self, store: Store = None, verbose: bool = True):
        self.store = store or Store()
        self.tracker = TokenTracker(self.store)
        self.verbose = verbose
        self._pending: dict[str, dict] = {}  # id → partial data

    # ─── mitmproxy hooks ──────────────────────────────────────────────────────

    def request(self, flow):
        """Called when request is received (before forwarding)."""
        # Assign a stable ID using mitmproxy's flow id
        req = flow.request
        url = req.pretty_url
        method = req.method
        headers = normalize_headers(dict(req.headers))
        content_type = headers.get("content-type", "")

        # Decode request body
        raw_body = req.content or b""
        ce = headers.get("content-encoding", "")
        body_str = decode_body(raw_body, content_type, ce)

        # Store partial record keyed by mitmproxy flow id
        self._pending[flow.id] = {
            "url": url,
            "method": method,
            "headers": headers,
            "body": body_str,
            "start_time": time.time(),
        }

    def response(self, flow):
        """Called when response is received."""
        pending = self._pending.pop(flow.id, None)
        if pending is None:
            return

        req = flow.request
        resp = flow.response

        url = pending["url"]
        method = pending["method"]
        req_headers = pending["headers"]
        req_body = pending["body"]

        resp_headers = normalize_headers(dict(resp.headers))
        resp_content_type = resp_headers.get("content-type", "")
        resp_encoding = resp_headers.get("content-encoding", "")

        raw_resp = resp.content or b""
        resp_body = decode_body(raw_resp, resp_content_type, resp_encoding)

        # ── Filtering ──────────────────────────────────────────────────────────
        capture, reason = should_capture(method, url, req_headers, resp_content_type)
        if not capture:
            return

        # ── Build FlowRecord ──────────────────────────────────────────────────
        parsed = urlparse(url)
        record = FlowRecord(
            timestamp=pending["start_time"],
            method=method,
            url=url,
            path=parsed.path,
            host=parsed.netloc,
            request_headers=req_headers,
            request_body=pretty_json(req_body) if req_body else "",
            response_status=resp.status_code,
            response_headers=resp_headers,
            response_body=pretty_json(resp_body) if resp_body else "",
        )
        record.notes.append(f"Captured because: {reason}")

        # ── Auth detection ────────────────────────────────────────────────────
        auth_info = detect_request_auth(req_headers)
        record.auth_type = auth_info.auth_type
        record.auth_token = auth_info.token_value
        if auth_info.is_authenticated:
            record.notes.append(f"Auth: {auth_info.summary()}")

        # ── Token tracking ────────────────────────────────────────────────────
        auth_notes = self.tracker.process_request_auth(record.id, auth_info)
        record.notes.extend(auth_notes)

        new_tokens = self.tracker.process_response(
            record.id, record.host, record.response_body, resp_headers
        )
        for tok in new_tokens:
            record.notes.append(f"Token issued: type={tok.token_type} id={tok.id}")
            record.tags.append("TOKEN_ISSUED")

        # ── Classification ────────────────────────────────────────────────────
        req_fields = extract_json_fields(req_body) | extract_form_fields(req_body)
        resp_fields = extract_json_fields(resp_body)
        classification = classify(method, parsed.path, req_fields, resp_fields)

        record.intent = classification.intent
        record.tags.extend(classification.tags)
        for r in classification.reasons:
            record.notes.append(f"Classify: {r}")

        # ── Status-based tags ─────────────────────────────────────────────────
        if resp.status_code == 401:
            record.tags.append("UNAUTHORIZED")
        elif resp.status_code == 403:
            record.tags.append("FORBIDDEN")
        elif resp.status_code >= 500:
            record.tags.append("SERVER_ERROR")
        elif resp.status_code >= 400:
            record.tags.append("CLIENT_ERROR")
        elif resp.status_code == 200 or resp.status_code == 201:
            record.tags.append("SUCCESS")

        # ── Deduplicate tags ──────────────────────────────────────────────────
        record.tags = list(dict.fromkeys(record.tags))

        # ── Persist ───────────────────────────────────────────────────────────
        self.store.save_flow(record)

        if self.verbose:
            self._print_capture(record)

    def _print_capture(self, record: FlowRecord):
        """Print a compact capture line to stdout."""
        status = record.response_status
        color = ""
        reset = "\033[0m"
        if status < 300:
            color = "\033[92m"   # green
        elif status < 400:
            color = "\033[93m"   # yellow
        elif status < 500:
            color = "\033[91m"   # red
        else:
            color = "\033[95m"   # magenta

        tags = " ".join(f"[{t}]" for t in record.tags[:4])
        print(
            f"{color}▶{reset} [{record.id}] "
            f"{record.method:6} {color}{status}{reset} "
            f"{record.host}{record.path[:60]}  "
            f"\033[36m{record.intent}\033[0m "
            f"\033[90m{tags}\033[0m"
        )


# ─── Standalone entry for mitmproxy addon usage ───────────────────────────────

def start():
    """Entry point when used as: mitmdump -s interceptor.py"""
    return FlowRecInterceptor()
