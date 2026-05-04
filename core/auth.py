"""
flowrec/core/auth.py
Auth detection engine — deterministic, rule-based.
Detects: Bearer tokens, CSRF tokens, API keys, Basic auth, Cookie auth.
"""

import re
from dataclasses import dataclass, field
from typing import Optional

# ─── Patterns ─────────────────────────────────────────────────────────────────

BEARER_RE = re.compile(r"^Bearer\s+([A-Za-z0-9\-_\.]+)", re.IGNORECASE)
BASIC_RE = re.compile(r"^Basic\s+([A-Za-z0-9+/=]+)", re.IGNORECASE)
JWT_RE = re.compile(r"^[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+$")

TOKEN_RESPONSE_KEYS = {
    "access_token", "accesstoken", "token", "id_token",
    "refresh_token", "refreshtoken", "auth_token", "authtoken",
    "jwt", "bearer",
}

CSRF_HEADERS = {"x-csrf-token", "x-xsrf-token", "x-csrftoken", "csrf-token"}
API_KEY_HEADERS = {"x-api-key", "api-key", "x-auth-token", "x-access-token"}


@dataclass
class AuthInfo:
    auth_type: str = "NONE"          # NONE | BEARER | CSRF | COOKIE | BASIC | API_KEY
    token_value: str = ""
    token_header: str = ""
    cookies: dict = field(default_factory=dict)
    csrf_token: str = ""
    is_authenticated: bool = False

    def summary(self) -> str:
        if self.auth_type == "NONE":
            return "No auth detected"
        parts = [f"type={self.auth_type}"]
        if self.token_value:
            masked = self.token_value[:6] + "..." + self.token_value[-4:] if len(self.token_value) > 12 else "***"
            parts.append(f"token={masked}")
        if self.csrf_token:
            parts.append(f"csrf={self.csrf_token[:8]}...")
        if self.cookies:
            parts.append(f"cookies=[{', '.join(list(self.cookies.keys())[:3])}]")
        return " | ".join(parts)


def detect_request_auth(headers: dict) -> AuthInfo:
    """
    Detect authentication mechanisms in request headers.
    Returns structured AuthInfo.
    """
    info = AuthInfo()
    lowered = {k.lower(): v for k, v in headers.items()}

    # ── Bearer token ──────────────────────────────────────────────────────────
    auth_val = lowered.get("authorization", "")
    if auth_val:
        m = BEARER_RE.match(auth_val)
        if m:
            info.auth_type = "BEARER"
            info.token_value = m.group(1)
            info.token_header = "authorization"
            info.is_authenticated = True
            return info

        m = BASIC_RE.match(auth_val)
        if m:
            info.auth_type = "BASIC"
            info.token_value = m.group(1)
            info.token_header = "authorization"
            info.is_authenticated = True
            return info

    # ── CSRF token ────────────────────────────────────────────────────────────
    for h in CSRF_HEADERS:
        if h in lowered:
            info.auth_type = "CSRF"
            info.csrf_token = lowered[h]
            info.token_header = h
            info.is_authenticated = True
            # still check for cookies too
            break

    # ── API key headers ───────────────────────────────────────────────────────
    for h in API_KEY_HEADERS:
        if h in lowered and info.auth_type == "NONE":
            info.auth_type = "API_KEY"
            info.token_value = lowered[h]
            info.token_header = h
            info.is_authenticated = True
            break

    # ── Cookie auth ───────────────────────────────────────────────────────────
    cookie_str = lowered.get("cookie", "")
    if cookie_str:
        cookies = _parse_cookie_string(cookie_str)
        info.cookies = cookies
        if cookies and info.auth_type == "NONE":
            # check for common session cookie names
            session_keys = {"session", "sessionid", "sess", "auth", "token", "jwt", "sid", "user_session"}
            for key in cookies:
                if key.lower() in session_keys:
                    info.auth_type = "COOKIE"
                    info.token_value = cookies[key]
                    info.token_header = "cookie"
                    info.is_authenticated = True
                    break
            if info.auth_type == "NONE" and cookies:
                info.auth_type = "COOKIE"
                info.is_authenticated = True

    return info


def detect_response_tokens(body_str: str, headers: dict) -> list[dict]:
    """
    Scan response body/headers for newly issued tokens.
    Returns list of {key, value, type}.
    """
    found = []
    from flowrec.core.parser import safe_json
    data = safe_json(body_str)

    if isinstance(data, dict):
        _scan_dict_for_tokens(data, found)

    # also check Set-Cookie
    lowered = {k.lower(): v for k, v in headers.items()}
    set_cookie = lowered.get("set-cookie", "")
    if set_cookie:
        cookies = _parse_set_cookie(set_cookie)
        for name, value in cookies.items():
            found.append({"key": name, "value": value, "type": "cookie"})

    return found


def _scan_dict_for_tokens(data: dict, found: list, depth: int = 0):
    if depth > 4:
        return
    for k, v in data.items():
        k_lower = k.lower()
        if k_lower in TOKEN_RESPONSE_KEYS:
            if isinstance(v, str) and len(v) > 8:
                token_type = "bearer"
                if JWT_RE.match(v):
                    token_type = "jwt"
                elif k_lower == "refresh_token":
                    token_type = "refresh"
                found.append({"key": k, "value": v, "type": token_type})
        elif isinstance(v, dict):
            _scan_dict_for_tokens(v, found, depth + 1)


def _parse_cookie_string(cookie_str: str) -> dict:
    """Parse Cookie: header value into dict."""
    result = {}
    for part in cookie_str.split(";"):
        part = part.strip()
        if "=" in part:
            key, _, val = part.partition("=")
            result[key.strip()] = val.strip()
    return result


def _parse_set_cookie(set_cookie: str) -> dict:
    """Extract name=value from Set-Cookie header."""
    result = {}
    # handle multiple cookies (some servers send comma-separated)
    cookies_raw = set_cookie.split(",") if "," in set_cookie else [set_cookie]
    for raw in cookies_raw:
        first_part = raw.strip().split(";")[0]
        if "=" in first_part:
            name, _, val = first_part.partition("=")
            result[name.strip()] = val.strip()
    return result


def is_jwt(token: str) -> bool:
    return bool(JWT_RE.match(token.strip())) if token else False
