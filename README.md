# flowrec — Local HTTPS API Flow Recorder & Analyzer

> Intercept, classify, and export API flows from any browser or app.  
> No AI. No cloud. Fully deterministic. Fully local.

---

## Features

| Component | What it does |
|---|---|
| **Proxy Layer** | mitmproxy-based HTTPS interception, HTTP/1.1 + HTTP/2 |
| **Filter Engine** | Drops static assets, analytics; keeps API/XHR traffic |
| **Auth Detector** | Identifies Bearer, Cookie, CSRF, Basic, API-Key auth |
| **Token Tracker** | Tracks token birth → usage → refresh across sessions |
| **Intent Classifier** | Labels each request (LOGIN, CHAT_SEND, TOKEN_REFRESH…) |
| **Flow Graph** | Builds dependency DAG from shared tokens / conversation IDs |
| **Export Engine** | Generates `curl` commands and Python `requests` snippets |
| **Flat-file Storage** | All data in `.json` + per-flow `.md` files — no database |

---

## Installation

```bash
git clone <repo>
cd flowrec
pip install -e .
# or just:
pip install mitmproxy brotli
```

---

## Quick Start

### 1. Start the proxy

```bash
flowrec start --port 8080
```

### 2. Configure your browser

Set HTTP/HTTPS proxy to `127.0.0.1:8080`.

### 3. Install the MITM certificate

```bash
flowrec cert     # prints instructions
```

Then visit `http://mitm.it` in your proxied browser.

### 4. Browse / use your app

All API traffic is captured and analyzed in real-time.

### 5. Inspect results

```bash
flowrec list                          # all flows
flowrec list --intent LOGIN           # filter by intent
flowrec list --method POST            # filter by method
flowrec show <id>                     # detailed view
flowrec graph                         # dependency graph
flowrec tokens                        # token lifecycle
flowrec summary                       # session.md overview
```

---

## Commands

```
flowrec start   [--port 8080] [--host 127.0.0.1] [--quiet] [--ssl-insecure]
flowrec list    [--intent X] [--host X] [--method X] [--status 2]
flowrec show    <id>
flowrec graph   [--json]
flowrec export  <id|all>  [--format curl|python|markdown|json] [-o file]
flowrec tokens
flowrec clear   [-y]
flowrec summary
flowrec cert
```

---

## Export Examples

### curl
```bash
flowrec export abc12345 --format curl
```
Output:
```bash
curl -X POST \
  'https://api.example.com/login' \
  -H 'content-type: application/json' \
  -d '{"email":"user@test.com","password":"secret"}'
```

### Python
```bash
flowrec export abc12345 --format python -o login.py
```

### All flows as Markdown
```bash
flowrec export all -o session_flows.md
```

---

## Data Storage

All data lives in `flowrec/data/`:

```
data/
├── flows.json          ← index of all flows (JSON array)
├── tokens.json         ← tracked tokens
├── graph.json          ← computed dependency graph
├── session.md          ← human-readable session summary
└── flows/
    ├── abc12345.md     ← per-flow markdown
    ├── def67890.md
    └── ...
```

No SQLite. No external database. Open the `.md` files in any editor.

---

## Intent Labels

| Intent | Trigger |
|---|---|
| `LOGIN` | Path `/login` or fields `{email, password}` |
| `TOKEN_REFRESH` | Path `/refresh` or `{grant_type, refresh_token}` |
| `CHAT_SEND` | Path `/chat` + POST, or `{message}` field |
| `AI_COMPLETION` | Path `/completions` + `{prompt}` |
| `GRAPHQL` | Path `/graphql` + POST |
| `PROFILE_GET` | Path `/me`, `/profile` + GET |
| `FILE_UPLOAD` | Path `/upload` or `{file}` field |
| `OAUTH_TOKEN` | Path `/oauth/token` |
| `DATA_FETCH` | Fallback for GET |
| `DATA_POST` | Fallback for POST |

---

## Token Refresh Detection

flowrec automatically detects this pattern:

```
GET /api/data        → 401 Unauthorized
POST /auth/refresh   → 200 + new access_token    (within 10s)
GET /api/data        → 200 OK  (retried)
```

View detected refresh events:
```bash
flowrec tokens
```

---

## Flow Graph

```bash
flowrec graph
```

ASCII output:
```
Flow Dependency Graph
════════════════════════════════════════
[a1b2c3d4] POST /login → LOGIN
  └─(intent_chain)─► [e5f6g7h8] POST /api/chat → CHAT_SEND
  └─(intent_chain)─► [i9j0k1l2] GET /api/profile → PROFILE_GET

[m3n4o5p6] GET /api/data → DATA_FETCH  (isolated)
```

---

## Running Tests

```bash
python -m flowrec.tests.test_flows
```

All 27 tests cover:
- Filter engine (6 cases)
- Auth detection (6 cases)
- Intent classifier (7 cases)
- Login flow simulation
- Chat flow + graph edges
- Token refresh detection
- Export (curl + Python)
- Storage (save, load, clear, markdown)

---

## Architecture

```
flowrec/
├── main.py                  ← entry point
├── proxy/
│   └── interceptor.py       ← mitmproxy addon
├── core/
│   ├── filter.py            ← request filtering rules
│   ├── parser.py            ← body decoding, JSON utils
│   ├── auth.py              ← auth detection
│   ├── token_tracker.py     ← token lifecycle
│   ├── classifier.py        ← intent classification
│   ├── flow_builder.py      ← dependency graph
│   └── exporter.py          ← curl + Python export
├── db/
│   └── models.py            ← FlowRecord, TokenRecord, Store
├── cli/
│   └── commands.py          ← CLI interface
├── tests/
│   └── test_flows.py        ← test suite
└── data/                    ← auto-created, all captured data
```

---

## License

MIT
