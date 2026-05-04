"""
flowrec/core/classifier.py
Intent classification engine — deterministic heuristics only.
No AI, no ML. Pure rule matching on path / payload / response.
"""

from dataclasses import dataclass, field

# ─── Rule Tables ──────────────────────────────────────────────────────────────

# (path_hint, method, intent, priority)
# Higher priority wins.
PATH_RULES = [
    # Auth flows
    ("/login",          None,   "LOGIN",           100),
    ("/signin",         None,   "LOGIN",           100),
    ("/sign-in",        None,   "LOGIN",           100),
    ("/auth/token",     None,   "AUTH_TOKEN",      100),
    ("/oauth/token",    None,   "OAUTH_TOKEN",     100),
    ("/logout",         None,   "LOGOUT",          100),
    ("/signout",        None,   "LOGOUT",          100),
    ("/register",       None,   "REGISTER",        100),
    ("/signup",         None,   "REGISTER",        100),
    ("/sign-up",        None,   "REGISTER",        100),
    ("/refresh",        None,   "TOKEN_REFRESH",    95),
    ("/token/refresh",  None,   "TOKEN_REFRESH",    95),
    ("/renew",          None,   "TOKEN_REFRESH",    95),
    ("/reauth",         None,   "TOKEN_REFRESH",    95),
    # Chat / messaging
    ("/chat",           "POST", "CHAT_SEND",        90),
    ("/message",        "POST", "MESSAGE_SEND",     90),
    ("/messages",       "POST", "MESSAGE_SEND",     90),
    ("/completions",    "POST", "AI_COMPLETION",    90),
    ("/generate",       "POST", "AI_GENERATE",      90),
    ("/stream",         "POST", "STREAM_START",     85),
    # Data CRUD
    ("/upload",         None,   "FILE_UPLOAD",      80),
    ("/download",       None,   "FILE_DOWNLOAD",    80),
    ("/search",         None,   "SEARCH",           75),
    ("/query",          "POST", "QUERY",            75),
    ("/graphql",        "POST", "GRAPHQL",          80),
    # Profile / settings
    ("/profile",        "GET",  "PROFILE_GET",      70),
    ("/profile",        "PUT",  "PROFILE_UPDATE",   70),
    ("/settings",       "GET",  "SETTINGS_GET",     70),
    ("/settings",       "PUT",  "SETTINGS_UPDATE",  70),
    ("/me",             "GET",  "PROFILE_GET",      70),
    ("/user",           "GET",  "USER_GET",         70),
    # Misc
    ("/ping",           None,   "HEALTHCHECK",      60),
    ("/health",         None,   "HEALTHCHECK",      60),
    ("/status",         "GET",  "STATUS_CHECK",     60),
    ("/webhook",        None,   "WEBHOOK",          65),
    ("/callback",       None,   "OAUTH_CALLBACK",   65),
]

# Payload field → intent hint
PAYLOAD_RULES = [
    ({"username", "password"},                  "LOGIN"),
    ({"email", "password"},                     "LOGIN"),
    ({"grant_type", "refresh_token"},           "TOKEN_REFRESH"),
    ({"grant_type"},                            "OAUTH_TOKEN"),
    ({"message", "content"},                    "CHAT_SEND"),
    ({"messages"},                              "CHAT_SEND"),
    ({"prompt"},                                "AI_COMPLETION"),
    ({"query"},                                 "SEARCH"),
    ({"file"},                                  "FILE_UPLOAD"),
    ({"refresh_token"},                         "TOKEN_REFRESH"),
    ({"code", "redirect_uri"},                  "OAUTH_CALLBACK"),
]

# Response field → tag
RESPONSE_RULES = [
    ({"access_token", "token"},     "TOKEN_ISSUED"),
    ({"refresh_token"},             "REFRESH_TOKEN_ISSUED"),
    ({"id_token"},                  "ID_TOKEN_ISSUED"),
    ({"user", "profile"},           "USER_DATA"),
    ({"error", "error_description"},"AUTH_ERROR"),
    ({"choices", "usage"},          "AI_RESPONSE"),
    ({"data"},                      "DATA_RESPONSE"),
]


@dataclass
class Classification:
    intent: str = "UNKNOWN"
    confidence: str = "LOW"      # LOW | MEDIUM | HIGH
    tags: list = field(default_factory=list)
    reasons: list = field(default_factory=list)


def classify(method: str, path: str, request_fields: set, response_fields: set) -> Classification:
    """
    Classify a request. Returns Classification with intent + explanation.
    """
    result = Classification()
    path_lower = path.lower().split("?")[0]
    method_upper = method.upper()

    # ── Phase 1: path rules ───────────────────────────────────────────────────
    best_priority = -1
    for (path_hint, rule_method, intent, priority) in PATH_RULES:
        if path_hint in path_lower:
            if rule_method is None or rule_method == method_upper:
                if priority > best_priority:
                    best_priority = priority
                    result.intent = intent
                    result.confidence = "HIGH"
                    result.reasons.append(f"path contains '{path_hint}' → {intent}")

    # ── Phase 2: payload rules ─────────────────────────────────────────────────
    if result.confidence != "HIGH" or result.intent == "UNKNOWN":
        for (field_set, intent) in PAYLOAD_RULES:
            if field_set.issubset(request_fields):
                result.intent = intent
                result.confidence = "HIGH"
                result.reasons.append(f"request has fields {field_set} → {intent}")
                break
        if not result.reasons:
            # partial match
            for (field_set, intent) in PAYLOAD_RULES:
                if field_set & request_fields:
                    result.intent = intent
                    result.confidence = "MEDIUM"
                    result.reasons.append(f"request partially matches fields {field_set & request_fields} → {intent}")
                    break

    # ── Phase 3: response tags ─────────────────────────────────────────────────
    for (field_set, tag) in RESPONSE_RULES:
        if field_set & response_fields:
            result.tags.append(tag)
            result.reasons.append(f"response contains {field_set & response_fields} → tag:{tag}")

    # ── Phase 4: method-based fallback ────────────────────────────────────────
    if result.intent == "UNKNOWN":
        fallback = {
            "GET": "DATA_FETCH",
            "POST": "DATA_POST",
            "PUT": "DATA_UPDATE",
            "PATCH": "DATA_PATCH",
            "DELETE": "DATA_DELETE",
        }
        result.intent = fallback.get(method_upper, "UNKNOWN")
        result.confidence = "LOW"
        result.reasons.append(f"fallback by HTTP method {method_upper}")

    return result


def build_explanation(classification: Classification, auth_type: str, depends_on: list) -> str:
    """
    Build a human-readable explanation string for a flow.
    """
    lines = [
        f"Intent: {classification.intent} (confidence: {classification.confidence})",
        f"Auth: {auth_type}",
    ]
    for r in classification.reasons:
        lines.append(f"  • {r}")
    if classification.tags:
        lines.append(f"Tags: {', '.join(classification.tags)}")
    if depends_on:
        lines.append(f"Depends on flows: {', '.join(depends_on)}")
    return "\n".join(lines)
