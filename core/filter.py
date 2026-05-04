"""
flowrec/core/filter.py
Deterministic request filtering engine.
"""

from urllib.parse import urlparse

# ─── Exclusion rules ──────────────────────────────────────────────────────────

EXCLUDED_EXTENSIONS = {
    ".css", ".js", ".map", ".png", ".jpg", ".jpeg", ".gif",
    ".ico", ".svg", ".woff", ".woff2", ".ttf", ".eot",
    ".webp", ".avif", ".mp4", ".webm", ".mp3", ".pdf",
    ".zip", ".gz", ".br",
}

EXCLUDED_DOMAINS = {
    "google-analytics.com", "googletagmanager.com", "analytics.google.com",
    "doubleclick.net", "facebook.com", "fbcdn.net", "hotjar.com",
    "segment.com", "mixpanel.com", "amplitude.com", "intercom.io",
    "sentry.io", "bugsnag.com", "newrelic.com", "datadog.com",
    "cloudflare.com", "cdn.jsdelivr.net", "unpkg.com",
    "fonts.googleapis.com", "fonts.gstatic.com",
}

EXCLUDED_PATH_PREFIXES = {
    "/static/", "/assets/", "/public/", "/_next/static/",
    "/favicon", "/__webpack", "/.well-known/",
}

# ─── Inclusion rules ──────────────────────────────────────────────────────────

INCLUDED_CONTENT_TYPES = {
    "application/json",
    "application/x-www-form-urlencoded",
    "multipart/form-data",
    "text/plain",  # some APIs return text/plain JSON
}

INCLUDED_REQUEST_CONTENT_TYPES = {
    "application/json",
    "application/x-www-form-urlencoded",
    "multipart/form-data",
}

XHR_FETCH_HEADERS = {"x-requested-with", "sec-fetch-dest", "sec-fetch-mode"}

API_PATH_HINTS = {
    "/api/", "/v1/", "/v2/", "/v3/", "/graphql",
    "/auth/", "/oauth/", "/login", "/logout",
    "/token", "/refresh", "/chat", "/ws/",
}


def should_capture(method: str, url: str, req_headers: dict, resp_content_type: str) -> tuple[bool, str]:
    """
    Returns (should_capture: bool, reason: str).
    All rules are deterministic.
    """
    parsed = urlparse(url)
    host = parsed.netloc.lower().strip()
    path = parsed.path.lower()

    # ── Domain exclusion ──────────────────────────────────────────────────────
    for excl in EXCLUDED_DOMAINS:
        if excl in host:
            return False, f"excluded domain: {excl}"

    # ── Extension exclusion ───────────────────────────────────────────────────
    path_clean = path.split("?")[0]
    for ext in EXCLUDED_EXTENSIONS:
        if path_clean.endswith(ext):
            return False, f"excluded extension: {ext}"

    # ── Path prefix exclusion ─────────────────────────────────────────────────
    for prefix in EXCLUDED_PATH_PREFIXES:
        if path.startswith(prefix):
            return False, f"excluded path prefix: {prefix}"

    # ── Always include mutations ───────────────────────────────────────────────
    if method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
        return True, f"mutation method: {method}"

    # ── Include if fetch/XHR headers present ──────────────────────────────────
    lowered_headers = {k.lower(): v.lower() for k, v in req_headers.items()}
    for hint_header in XHR_FETCH_HEADERS:
        if hint_header in lowered_headers:
            val = lowered_headers[hint_header]
            if hint_header == "sec-fetch-dest" and val in ("empty", "document"):
                return True, "sec-fetch-dest: empty/document (XHR/Fetch)"
            if hint_header == "x-requested-with":
                return True, "x-requested-with present (XHR)"

    # ── Include if response is JSON ───────────────────────────────────────────
    if resp_content_type:
        for ct in INCLUDED_CONTENT_TYPES:
            if ct in resp_content_type.lower():
                return True, f"response content-type: {ct}"

    # ── Include if path looks like an API ─────────────────────────────────────
    for hint in API_PATH_HINTS:
        if hint in path:
            return True, f"API path hint: {hint}"

    # ── Authorization header present → likely API call ────────────────────────
    if "authorization" in lowered_headers:
        return True, "Authorization header present"

    return False, "no match"


def is_json_content_type(ct: str) -> bool:
    return "application/json" in ct.lower() if ct else False
