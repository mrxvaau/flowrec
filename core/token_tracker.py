"""
flowrec/core/token_tracker.py
Token lifecycle engine — tracks creation, usage, refresh, expiry.
Fully deterministic. No ML.
"""

from datetime import datetime
from flowrec.db.models import TokenRecord, Store
from flowrec.core.auth import detect_response_tokens, AuthInfo


class TokenTracker:
    def __init__(self, store: Store):
        self.store = store
        # in-memory cache: token_value → TokenRecord
        self._cache: dict[str, TokenRecord] = {}
        self._load_cache()

    def _load_cache(self):
        for t in self.store.list_tokens():
            self._cache[t.value] = t

    # ─── Public API ───────────────────────────────────────────────────────────

    def process_response(self, flow_id: str, domain: str, body_str: str, headers: dict) -> list[TokenRecord]:
        """
        Scan response for new tokens. Register and return newly found ones.
        """
        found_tokens = detect_response_tokens(body_str, headers)
        new_records = []

        for ft in found_tokens:
            value = ft["value"]
            if not value or len(value) < 8:
                continue

            if value in self._cache:
                # seen before — update
                existing = self._cache[value]
                existing.last_used = datetime.now().timestamp()
                self.store.save_token(existing)
            else:
                # new token
                record = TokenRecord(
                    value=value,
                    token_type=ft["type"],
                    domain=domain,
                    source_flow_id=flow_id,
                )
                self._cache[value] = record
                self.store.save_token(record)
                new_records.append(record)

        return new_records

    def process_request_auth(self, flow_id: str, auth_info: AuthInfo) -> list[str]:
        """
        Track usage of a token seen in a request.
        Returns list of notes.
        """
        notes = []
        if not auth_info.is_authenticated:
            return notes

        if auth_info.token_value:
            value = auth_info.token_value
            if value in self._cache:
                tok = self._cache[value]
                tok.last_used = datetime.now().timestamp()
                self.store.save_token(tok)
                notes.append(f"Using known {tok.token_type} token (id={tok.id}) from flow {tok.source_flow_id}")
            else:
                # seen for the first time in a request — register as external
                tok = TokenRecord(
                    value=value,
                    token_type=auth_info.auth_type.lower(),
                    domain="",
                    source_flow_id=flow_id,
                )
                self._cache[value] = tok
                self.store.save_token(tok)
                notes.append(f"First use of {auth_info.auth_type} token (id={tok.id})")

        return notes

    def detect_refresh_flow(self, flows: list) -> list[dict]:
        """
        Scan a sequence of flows and detect 401 → refresh → new-token patterns.
        Returns list of detected refresh events:
        {trigger_id, refresh_id, new_token_id, description}
        """
        events = []
        # Index flows by id
        flow_map = {f.id: f for f in flows}
        sorted_flows = sorted(flows, key=lambda f: f.timestamp)

        i = 0
        while i < len(sorted_flows):
            flow = sorted_flows[i]

            if flow.response_status == 401:
                # look ahead for a refresh request within 10 seconds
                window = [
                    f for f in sorted_flows[i + 1:]
                    if f.timestamp - flow.timestamp < 10.0
                ]
                for candidate in window:
                    path = candidate.path.lower()
                    if any(hint in path for hint in ("/refresh", "/token", "/auth", "/renew", "/reauth")):
                        # check if response contains a new token
                        from flowrec.core.parser import safe_json
                        resp = safe_json(candidate.response_body or "")
                        has_token = False
                        new_token_val = ""
                        if isinstance(resp, dict):
                            for k in ("access_token", "token", "id_token", "jwt"):
                                if k in resp:
                                    has_token = True
                                    new_token_val = resp[k]
                                    break
                        events.append({
                            "trigger_id": flow.id,
                            "refresh_id": candidate.id,
                            "new_token": new_token_val[:20] + "..." if new_token_val else "?",
                            "description": (
                                f"Flow {flow.id} got 401 → "
                                f"flow {candidate.id} called {candidate.path} → "
                                f"{'new token issued' if has_token else 'token response unclear'}"
                            ),
                        })
                        break
            i += 1

        return events

    def get_token_for_flow(self, flow_id: str) -> list[TokenRecord]:
        """Return all tokens that originated from this flow."""
        return [t for t in self._cache.values() if t.source_flow_id == flow_id]
