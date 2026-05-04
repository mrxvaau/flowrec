"""
flowrec/core/flow_builder.py
Flow correlation engine — builds dependency edges between requests.
Uses timestamp proximity, shared tokens, shared cookies, path sequences.
"""

from flowrec.db.models import FlowRecord, Store


# ─── Correlation config ───────────────────────────────────────────────────────

TIME_WINDOW_SECONDS = 5.0      # flows within this window are candidates
REFRESH_TRIGGER_WINDOW = 10.0  # 401 → refresh within this window


class FlowBuilder:
    def __init__(self, store: Store):
        self.store = store

    def correlate_all(self) -> tuple[list, list]:
        """
        Rebuild all edges from scratch.
        Returns (nodes, edges) where edges = [{source, target, reason}].
        """
        flows = self.store.list_flows()
        if not flows:
            return [], []

        sorted_flows = sorted(flows, key=lambda f: f.timestamp)
        nodes = [{"id": f.id, "intent": f.intent, "path": f.path, "method": f.method} for f in sorted_flows]
        edges = []
        seen_pairs = set()

        for i, flow in enumerate(sorted_flows):
            # ── Rule 1: shared bearer token ──────────────────────────────────
            if flow.auth_token:
                token_val = flow.auth_token
                # find the flow that ISSUED this token
                for prev in sorted_flows[:i]:
                    if token_val in (prev.response_body or ""):
                        pair = (prev.id, flow.id)
                        if pair not in seen_pairs:
                            edges.append({"source": prev.id, "target": flow.id, "reason": "shared_token"})
                            seen_pairs.add(pair)

            # ── Rule 2: 401 → refresh pattern ────────────────────────────────
            if flow.response_status == 401:
                for candidate in sorted_flows[i + 1:]:
                    if candidate.timestamp - flow.timestamp > REFRESH_TRIGGER_WINDOW:
                        break
                    if any(h in candidate.path.lower() for h in ("/refresh", "/token", "/renew")):
                        pair = (flow.id, candidate.id)
                        if pair not in seen_pairs:
                            edges.append({"source": flow.id, "target": candidate.id, "reason": "401_refresh"})
                            seen_pairs.add(pair)

            # ── Rule 3: sequential intent chain (LOGIN → AUTH → API) ─────────
            INTENT_CHAIN = ["LOGIN", "AUTH_TOKEN", "OAUTH_TOKEN", "OAUTH_CALLBACK", "TOKEN_REFRESH", "CHAT_SEND"]
            if flow.intent in INTENT_CHAIN:
                current_idx = INTENT_CHAIN.index(flow.intent)
                if current_idx > 0:
                    # look backward for the previous intent in chain
                    prev_intent = INTENT_CHAIN[current_idx - 1]
                    for prev in reversed(sorted_flows[:i]):
                        if prev.intent == prev_intent:
                            if flow.timestamp - prev.timestamp < 60.0:  # within 1 min
                                pair = (prev.id, flow.id)
                                if pair not in seen_pairs:
                                    edges.append({"source": prev.id, "target": flow.id, "reason": "intent_chain"})
                                    seen_pairs.add(pair)
                            break

            # ── Rule 4: shared conversation/session ID in body ────────────────
            from flowrec.core.parser import safe_json
            req_data = safe_json(flow.request_body or "")
            if isinstance(req_data, dict):
                for key in ("conversation_id", "session_id", "thread_id", "chat_id"):
                    val = req_data.get(key)
                    if val:
                        for prev in sorted_flows[:i]:
                            prev_data = safe_json(prev.request_body or "") or {}
                            if isinstance(prev_data, dict) and prev_data.get(key) == val:
                                pair = (prev.id, flow.id)
                                if pair not in seen_pairs:
                                    edges.append({"source": prev.id, "target": flow.id, "reason": f"shared_{key}"})
                                    seen_pairs.add(pair)
                                break

        # persist
        self.store.save_graph(nodes, edges)
        return nodes, edges

    def get_dependencies(self, flow_id: str) -> list[str]:
        """Return IDs of flows that the given flow depends on."""
        graph = self.store.get_graph()
        deps = []
        for edge in graph.get("edges", []):
            if edge["target"] == flow_id:
                deps.append(edge["source"])
        return deps

    def ascii_graph(self) -> str:
        """Render a compact ASCII representation of the flow graph."""
        nodes, edges = self.correlate_all()
        if not nodes:
            return "(empty graph)"

        # build adjacency
        children: dict[str, list] = {n["id"]: [] for n in nodes}
        parents: dict[str, list] = {n["id"]: [] for n in nodes}
        for e in edges:
            children[e["source"]].append((e["target"], e["reason"]))
            parents[e["target"]].append(e["source"])

        node_map = {n["id"]: n for n in nodes}
        lines = ["Flow Dependency Graph", "=" * 40]

        # roots = nodes with no parents
        roots = [n for n in nodes if not parents[n["id"]]]

        visited = set()

        def render(node_id, depth=0, prefix=""):
            if node_id in visited:
                return
            visited.add(node_id)
            n = node_map[node_id]
            label = f"[{n['id']}] {n['method']} {n['path']} → {n['intent']}"
            lines.append(prefix + label)
            for child_id, reason in children[node_id]:
                edge_label = f"  └─({reason})─► "
                render(child_id, depth + 1, " " * (depth * 4) + edge_label)

        for root in roots:
            render(root["id"])
            lines.append("")

        # orphans (isolated nodes)
        for n in nodes:
            if n["id"] not in visited:
                lines.append(f"[{n['id']}] {n['method']} {n['path']} → {n['intent']}  (isolated)")

        return "\n".join(lines)
