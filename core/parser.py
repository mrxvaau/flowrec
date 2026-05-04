"""
flowrec/core/parser.py
Parse and normalize raw request/response data.
Handles gzip/br decompression, JSON parsing, chunked bodies.
"""

import gzip
import json
import zlib
from urllib.parse import urlparse, parse_qs, unquote


def decompress_body(data: bytes, encoding: str) -> bytes:
    """Decompress gzip / deflate / br encoded bodies."""
    if not data:
        return b""
    encoding = (encoding or "").lower().strip()
    try:
        if encoding == "gzip":
            return gzip.decompress(data)
        elif encoding == "deflate":
            try:
                return zlib.decompress(data)
            except zlib.error:
                return zlib.decompress(data, -zlib.MAX_WBITS)
        elif encoding == "br":
            try:
                import brotli
                return brotli.decompress(data)
            except ImportError:
                return data  # brotli not installed, return raw
    except Exception:
        pass
    return data


def decode_body(raw: bytes, content_type: str = "", content_encoding: str = "") -> str:
    """Decompress + decode body bytes to string."""
    if not raw:
        return ""
    decompressed = decompress_body(raw, content_encoding)
    charset = "utf-8"
    if "charset=" in (content_type or ""):
        try:
            charset = content_type.split("charset=")[-1].split(";")[0].strip()
        except Exception:
            charset = "utf-8"
    try:
        return decompressed.decode(charset, errors="replace")
    except Exception:
        return decompressed.decode("utf-8", errors="replace")


def safe_json(text: str) -> dict | list | None:
    """Parse JSON safely. Returns None on failure."""
    if not text:
        return None
    text = text.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError):
        # try stripping BOM / common artifacts
        try:
            return json.loads(text.lstrip("\ufeff"))
        except Exception:
            return None


def pretty_json(text: str) -> str:
    """Return prettified JSON string, or original text if not JSON."""
    parsed = safe_json(text)
    if parsed is not None:
        return json.dumps(parsed, indent=2, ensure_ascii=False)
    return text


def parse_url(url: str) -> dict:
    """Parse a URL into components."""
    p = urlparse(url)
    return {
        "scheme": p.scheme,
        "host": p.netloc,
        "path": p.path or "/",
        "query": parse_qs(p.query),
        "fragment": p.fragment,
    }


def extract_json_fields(body: str) -> set[str]:
    """Recursively collect all keys from a JSON body."""
    fields = set()
    data = safe_json(body)
    if isinstance(data, dict):
        _collect_keys(data, fields)
    return fields


def _collect_keys(obj, acc: set, depth: int = 0):
    if depth > 5:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            acc.add(k.lower())
            _collect_keys(v, acc, depth + 1)
    elif isinstance(obj, list):
        for item in obj[:5]:  # only check first 5 items
            _collect_keys(item, acc, depth + 1)


def extract_form_fields(body: str) -> set[str]:
    """Extract field names from application/x-www-form-urlencoded body."""
    fields = set()
    if not body:
        return fields
    try:
        parts = body.split("&")
        for part in parts:
            key = part.split("=")[0]
            fields.add(unquote(key).lower())
    except Exception:
        pass
    return fields


def normalize_headers(raw_headers) -> dict:
    """Normalize headers to lowercase keys, string values."""
    result = {}
    if isinstance(raw_headers, dict):
        for k, v in raw_headers.items():
            result[k.lower()] = str(v)
    elif hasattr(raw_headers, "items"):
        for k, v in raw_headers.items():
            result[k.lower()] = str(v)
    return result
