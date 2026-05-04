"""
flowrec/core/exporter.py
Export engine — generates curl commands and Python requests code.
"""

import json
import shlex
from flowrec.db.models import FlowRecord
from flowrec.core.parser import safe_json


def export_curl(flow: FlowRecord) -> str:
    """Generate a curl command from a FlowRecord."""
    lines = [f"curl -X {flow.method.upper()} \\"]
    lines.append(f"  '{flow.url}' \\")

    for k, v in flow.request_headers.items():
        k_lower = k.lower()
        # replace actual token with placeholder
        if k_lower == "authorization":
            v = _mask_auth(v)
        elif k_lower in ("cookie", "set-cookie"):
            continue  # skip raw cookies
        lines.append(f"  -H {shlex.quote(f'{k}: {v}')} \\")

    if flow.request_body:
        body = flow.request_body.strip()
        ct = flow.request_headers.get("content-type", flow.request_headers.get("Content-Type", ""))
        if "json" in ct.lower():
            # prettify then re-minify
            parsed = safe_json(body)
            if parsed is not None:
                body = json.dumps(parsed)
        lines.append(f"  -d {shlex.quote(body)} \\")

    # remove trailing backslash from last line
    result = "\n".join(lines)
    if result.endswith(" \\"):
        result = result[:-2]
    return result


def export_python(flow: FlowRecord) -> str:
    """Generate a Python requests snippet from a FlowRecord."""
    ct = flow.request_headers.get("content-type", flow.request_headers.get("Content-Type", ""))
    is_json = "json" in ct.lower()

    headers = {}
    for k, v in flow.request_headers.items():
        k_lower = k.lower()
        if k_lower == "authorization":
            v = _mask_auth(v)
        elif k_lower in ("host", "content-length", "transfer-encoding"):
            continue
        headers[k] = v

    lines = [
        "import requests",
        "",
        f"# flowrec export — {flow.intent}",
        f"# Flow ID: {flow.id}",
        f"# Original URL: {flow.url}",
        "",
        f"url = {repr(flow.url)}",
        "",
        f"headers = {json.dumps(headers, indent=4)}",
        "",
    ]

    if flow.request_body:
        parsed = safe_json(flow.request_body)
        if is_json and parsed is not None:
            lines.append(f"payload = {json.dumps(parsed, indent=4)}")
            lines.append("")
            lines.append(
                f"response = requests.{flow.method.lower()}("
                f"url, headers=headers, json=payload)"
            )
        else:
            lines.append(f"data = {repr(flow.request_body)}")
            lines.append("")
            lines.append(
                f"response = requests.{flow.method.lower()}("
                f"url, headers=headers, data=data)"
            )
    else:
        lines.append(
            f"response = requests.{flow.method.lower()}(url, headers=headers)"
        )

    lines += [
        "",
        "print(response.status_code)",
        "print(response.json())",
    ]

    return "\n".join(lines)


def export_markdown(flow: FlowRecord) -> str:
    """Export a single flow as a self-contained Markdown doc."""
    return flow.to_markdown()


def export_all_flows_md(flows: list[FlowRecord]) -> str:
    """Export all flows to a single Markdown document."""
    sections = ["# flowrec — All Captured Flows", ""]
    for f in sorted(flows, key=lambda x: x.timestamp):
        sections.append(f.to_markdown())
        sections.append("\n---\n")
    return "\n".join(sections)


def _mask_auth(value: str) -> str:
    """Replace token value with a placeholder."""
    lower = value.lower()
    if lower.startswith("bearer "):
        return "Bearer <YOUR_TOKEN>"
    if lower.startswith("basic "):
        return "Basic <BASE64_CREDENTIALS>"
    return "<AUTH_VALUE>"
