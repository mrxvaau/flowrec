"""
flowrec/db/models.py
Data models and flat-file storage engine (.md + .json)
"""

import json
import os
import uuid
from dataclasses import dataclass, field, asdict
from typing import Optional
from datetime import datetime

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data")


# ─── Data Classes ────────────────────────────────────────────────────────────

@dataclass
class FlowRecord:
    id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    timestamp: float = field(default_factory=lambda: datetime.now().timestamp())
    method: str = ""
    url: str = ""
    path: str = ""
    host: str = ""

    request_headers: dict = field(default_factory=dict)
    request_body: str = ""

    response_status: int = 0
    response_headers: dict = field(default_factory=dict)
    response_body: str = ""

    tags: list = field(default_factory=list)
    notes: list = field(default_factory=list)

    # enriched fields
    intent: str = "UNKNOWN"
    auth_type: str = "NONE"
    auth_token: str = ""
    depends_on: list = field(default_factory=list)  # list of flow IDs

    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict):
        return cls(**d)

    def to_markdown(self) -> str:
        ts = datetime.fromtimestamp(self.timestamp).strftime("%Y-%m-%d %H:%M:%S")
        lines = [
            f"# Flow {self.id}",
            f"",
            f"**Time:** {ts}  ",
            f"**Intent:** `{self.intent}`  ",
            f"**Method:** `{self.method}`  ",
            f"**URL:** `{self.url}`  ",
            f"**Status:** `{self.response_status}`  ",
            f"**Auth:** `{self.auth_type}`  ",
            f"",
            f"## Tags",
            ", ".join(f"`{t}`" for t in self.tags) or "_none_",
            f"",
            f"## Notes",
        ]
        for n in self.notes:
            lines.append(f"- {n}")
        if not self.notes:
            lines.append("_none_")
        lines += [
            f"",
            f"## Request Headers",
            f"```",
        ]
        for k, v in self.request_headers.items():
            lines.append(f"{k}: {v}")
        lines += [
            f"```",
            f"",
            f"## Request Body",
            f"```json",
            self.request_body or "_empty_",
            f"```",
            f"",
            f"## Response Headers",
            f"```",
        ]
        for k, v in self.response_headers.items():
            lines.append(f"{k}: {v}")
        lines += [
            f"```",
            f"",
            f"## Response Body",
            f"```json",
            self.response_body[:4000] if self.response_body else "_empty_",
            f"```",
            f"",
            f"## Dependencies",
            ", ".join(self.depends_on) or "_none_",
        ]
        return "\n".join(lines)


@dataclass
class TokenRecord:
    id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    value: str = ""
    token_type: str = "bearer"  # bearer | csrf | cookie | apikey
    domain: str = ""
    created_at: float = field(default_factory=lambda: datetime.now().timestamp())
    last_used: float = 0.0
    source_flow_id: str = ""
    refresh_count: int = 0
    is_active: bool = True

    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict):
        return cls(**d)


# ─── Storage Engine ───────────────────────────────────────────────────────────

class Store:
    """Flat-file storage using JSON for index and .md for human-readable records."""

    FLOWS_JSON = os.path.join(DATA_DIR, "flows.json")
    TOKENS_JSON = os.path.join(DATA_DIR, "tokens.json")
    GRAPH_JSON = os.path.join(DATA_DIR, "graph.json")
    FLOWS_MD_DIR = os.path.join(DATA_DIR, "flows")
    SESSION_MD = os.path.join(DATA_DIR, "session.md")

    def __init__(self):
        os.makedirs(DATA_DIR, exist_ok=True)
        os.makedirs(self.FLOWS_MD_DIR, exist_ok=True)
        self._ensure_files()

    def _ensure_files(self):
        for path, default in [
            (self.FLOWS_JSON, []),
            (self.TOKENS_JSON, []),
            (self.GRAPH_JSON, {"nodes": [], "edges": []}),
        ]:
            if not os.path.exists(path):
                self._write_json(path, default)

    # ── JSON helpers ──────────────────────────────────────────────────────────

    def _read_json(self, path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, FileNotFoundError):
            return None

    def _write_json(self, path, data):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    # ── Flow operations ───────────────────────────────────────────────────────

    def save_flow(self, flow: FlowRecord):
        flows = self._read_json(self.FLOWS_JSON) or []
        # update if exists, else append
        existing_ids = [f["id"] for f in flows]
        d = flow.to_dict()
        if flow.id in existing_ids:
            flows = [d if f["id"] == flow.id else f for f in flows]
        else:
            flows.append(d)
        self._write_json(self.FLOWS_JSON, flows)
        # write individual .md
        md_path = os.path.join(self.FLOWS_MD_DIR, f"{flow.id}.md")
        with open(md_path, "w", encoding="utf-8") as f:
            f.write(flow.to_markdown())

    def get_flow(self, flow_id: str) -> Optional[FlowRecord]:
        flows = self._read_json(self.FLOWS_JSON) or []
        for f in flows:
            if f["id"] == flow_id:
                return FlowRecord.from_dict(f)
        return None

    def list_flows(self) -> list[FlowRecord]:
        flows = self._read_json(self.FLOWS_JSON) or []
        return [FlowRecord.from_dict(f) for f in flows]

    def delete_flow(self, flow_id: str):
        flows = self._read_json(self.FLOWS_JSON) or []
        flows = [f for f in flows if f["id"] != flow_id]
        self._write_json(self.FLOWS_JSON, flows)
        md_path = os.path.join(self.FLOWS_MD_DIR, f"{flow_id}.md")
        if os.path.exists(md_path):
            os.remove(md_path)

    def clear_flows(self):
        self._write_json(self.FLOWS_JSON, [])
        self._write_json(self.GRAPH_JSON, {"nodes": [], "edges": []})
        for f in os.listdir(self.FLOWS_MD_DIR):
            os.remove(os.path.join(self.FLOWS_MD_DIR, f))

    # ── Token operations ──────────────────────────────────────────────────────

    def save_token(self, token: TokenRecord):
        tokens = self._read_json(self.TOKENS_JSON) or []
        existing_ids = [t["id"] for t in tokens]
        d = token.to_dict()
        if token.id in existing_ids:
            tokens = [d if t["id"] == token.id else t for t in tokens]
        else:
            tokens.append(d)
        self._write_json(self.TOKENS_JSON, tokens)

    def get_token_by_value(self, value: str) -> Optional[TokenRecord]:
        tokens = self._read_json(self.TOKENS_JSON) or []
        for t in tokens:
            if t["value"] == value:
                return TokenRecord.from_dict(t)
        return None

    def list_tokens(self) -> list[TokenRecord]:
        tokens = self._read_json(self.TOKENS_JSON) or []
        return [TokenRecord.from_dict(t) for t in tokens]

    def get_active_token_for_domain(self, domain: str) -> Optional[TokenRecord]:
        tokens = self._read_json(self.TOKENS_JSON) or []
        for t in reversed(tokens):  # most recent first
            if t["domain"] == domain and t.get("is_active", True) and t["token_type"] == "bearer":
                return TokenRecord.from_dict(t)
        return None

    # ── Graph operations ──────────────────────────────────────────────────────

    def save_graph(self, nodes: list, edges: list):
        self._write_json(self.GRAPH_JSON, {"nodes": nodes, "edges": edges})

    def get_graph(self) -> dict:
        return self._read_json(self.GRAPH_JSON) or {"nodes": [], "edges": []}

    # ── Session summary ───────────────────────────────────────────────────────

    def write_session_summary(self, flows: list[FlowRecord], tokens: list[TokenRecord]):
        lines = [
            "# flowrec Session Summary",
            f"",
            f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  ",
            f"**Total Flows:** {len(flows)}  ",
            f"**Total Tokens Seen:** {len(tokens)}  ",
            f"",
            "## Flow Index",
            "",
            "| ID | Method | Host | Path | Status | Intent | Auth |",
            "|----|--------|------|------|--------|--------|------|",
        ]
        for f in flows:
            lines.append(
                f"| {f.id} | {f.method} | {f.host} | {f.path} | {f.response_status} | {f.intent} | {f.auth_type} |"
            )
        lines += [
            "",
            "## Token Index",
            "",
            "| ID | Type | Domain | Active | Source Flow |",
            "|----|------|--------|--------|-------------|",
        ]
        for t in tokens:
            lines.append(
                f"| {t.id} | {t.token_type} | {t.domain} | {t.is_active} | {t.source_flow_id} |"
            )
        with open(self.SESSION_MD, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
