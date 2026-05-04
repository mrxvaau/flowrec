"""
flowrec/cli/commands.py
CLI interface — argparse based.
"""

import argparse
import json
import os
import sys
import textwrap
from datetime import datetime

from flowrec.db.models import Store, FlowRecord
from flowrec.core.flow_builder import FlowBuilder
from flowrec.core.exporter import export_curl, export_python, export_all_flows_md
from flowrec.core.token_tracker import TokenTracker


# ─── Colors ───────────────────────────────────────────────────────────────────

def c(text, code): return f"\033[{code}m{text}\033[0m"
def green(t):  return c(t, "92")
def yellow(t): return c(t, "93")
def red(t):    return c(t, "91")
def cyan(t):   return c(t, "96")
def bold(t):   return c(t, "1")
def dim(t):    return c(t, "2")

STATUS_COLOR = {2: green, 3: yellow, 4: red, 5: lambda t: c(t, "95")}
def color_status(code): return STATUS_COLOR.get(code // 100, str)(str(code))
def color_method(m):
    return c(m, {"GET":"94","POST":"92","PUT":"93","PATCH":"93","DELETE":"91"}.get(m.upper(),"97"))


# ─── start ────────────────────────────────────────────────────────────────────

def cmd_start(args):
    port  = args.port
    host  = args.host
    verbose = not args.quiet

    print(bold(cyan("  ┌────────────────────────────────────────┐")))
    print(bold(cyan("  │   flowrec — API Flow Recorder          │")))
    print(bold(cyan("  └────────────────────────────────────────┘")))
    print(f"  {bold('Proxy:')}  {host}:{port}")
    print(f"  {bold('Data:')}   {Store.FLOWS_JSON}")
    print(f"  {bold('Cert:')}   python run.py cert\n")
    print(dim("  Configure browser/app proxy → 127.0.0.1:" + str(port)))
    print(dim("  Visit http://mitm.it to install the MITM certificate"))
    print(dim("  Press Ctrl+C to stop.\n"))

    try:
        import mitmproxy
    except ImportError:
        print(red("ERROR: mitmproxy not installed.  Run: pip install mitmproxy"))
        sys.exit(1)

    # ── Write addon script ────────────────────────────────────────────────────
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    parent_root  = os.path.dirname(project_root)
    addon_path   = os.path.join(project_root, "_addon_runner.py")

    with open(addon_path, "w") as f:
        f.write(textwrap.dedent(f"""\
            import sys
            sys.path.insert(0, {repr(parent_root)})
            sys.path.insert(0, {repr(project_root)})
            from flowrec.proxy.interceptor import FlowRecInterceptor
            from flowrec.db.models import Store
            store = Store()
            addons = [FlowRecInterceptor(store=store, verbose={verbose})]
        """))

    # ── Build argv for mitmdump ───────────────────────────────────────────────
    argv = [
        "mitmdump",
        "-s", addon_path,
        "--listen-host", host,
        "--listen-port", str(port),
    ]
    if args.ssl_insecure:
        argv += ["--ssl-insecure"]

    # ── Launch mitmdump in-process (blocks until Ctrl+C) ─────────────────────
    # This avoids all PATH / subprocess issues on Windows.
    old_argv = sys.argv
    sys.argv  = argv
    try:
        from mitmproxy.tools.main import mitmdump
        mitmdump()
    except KeyboardInterrupt:
        pass
    except SystemExit:
        pass
    finally:
        sys.argv = old_argv
        if os.path.exists(addon_path):
            os.remove(addon_path)
        print("\n" + yellow("  Stopped.  Run: python run.py summary"))


# ─── list ─────────────────────────────────────────────────────────────────────

def cmd_list(args):
    store = Store()
    flows = store.list_flows()

    if not flows:
        print(dim("  No flows captured yet.  Run: python run.py start"))
        return

    if args.intent: flows = [f for f in flows if args.intent.upper() in f.intent.upper()]
    if args.host:   flows = [f for f in flows if args.host.lower() in f.host.lower()]
    if args.method: flows = [f for f in flows if f.method.upper() == args.method.upper()]
    if args.status: flows = [f for f in flows if str(f.response_status).startswith(str(args.status)[0])]

    flows = sorted(flows, key=lambda f: f.timestamp)
    print(bold(f"\n  {len(flows)} flow(s)\n"))
    print(f"  {'ID':8} {'TIME':9} {'MTH':6} {'ST':4} {'HOST':28} {'PATH':38} {'INTENT':20} {'AUTH'}")
    print("  " + "─" * 120)

    for f in flows:
        ts = datetime.fromtimestamp(f.timestamp).strftime("%H:%M:%S")
        print(
            f"  {cyan(f.id):8}  {dim(ts)}  "
            f"{color_method(f.method):6}  {color_status(f.response_status):4}  "
            f"{f.host[:26]:28}  {f.path[:36]:38}  "
            f"{bold(f.intent[:18]):20}  {dim(f.auth_type)}"
        )
    print()


# ─── show ─────────────────────────────────────────────────────────────────────

def cmd_show(args):
    store = Store()
    flow  = store.get_flow(args.id)
    if not flow:
        print(red(f"  Flow '{args.id}' not found.")); sys.exit(1)

    ts = datetime.fromtimestamp(flow.timestamp).strftime("%Y-%m-%d %H:%M:%S")
    print(bold(f"\n  ═══ Flow {cyan(flow.id)} ═══\n"))
    print(f"  {bold('Time:')}    {ts}")
    print(f"  {bold('Intent:')}  {bold(cyan(flow.intent))}")
    print(f"  {bold('Method:')}  {color_method(flow.method)}")
    print(f"  {bold('URL:')}     {flow.url}")
    print(f"  {bold('Status:')}  {color_status(flow.response_status)}")
    print(f"  {bold('Auth:')}    {flow.auth_type}")
    if flow.tags:
        print(f"  {bold('Tags:')}    {', '.join(yellow(t) for t in flow.tags)}")

    print(f"\n  {bold('── Request Headers ──')}")
    for k, v in list(flow.request_headers.items())[:15]:
        if k.lower() == "authorization": v = v[:20] + "..."
        print(f"    {dim(k)}: {v}")

    if flow.request_body:
        print(f"\n  {bold('── Request Body ──')}")
        for line in flow.request_body.splitlines()[:30]:
            print(f"    {line}")

    print(f"\n  {bold('── Response Headers ──')}")
    for k, v in list(flow.response_headers.items())[:10]:
        print(f"    {dim(k)}: {v}")

    if flow.response_body:
        print(f"\n  {bold('── Response Body (40 lines) ──')}")
        for line in flow.response_body.splitlines()[:40]:
            print(f"    {line}")

    if flow.notes:
        print(f"\n  {bold('── Analysis ──')}")
        for n in flow.notes:
            print(f"    • {dim(n)}")
    print()


# ─── graph ────────────────────────────────────────────────────────────────────

def cmd_graph(args):
    store   = Store()
    builder = FlowBuilder(store)
    if args.json:
        nodes, edges = builder.correlate_all()
        print(json.dumps({"nodes": nodes, "edges": edges}, indent=2))
    else:
        print(bold("\n  Flow Dependency Graph\n"))
        print(builder.ascii_graph())
        print()


# ─── export ───────────────────────────────────────────────────────────────────

def cmd_export(args):
    store = Store()
    if args.id == "all":
        flows   = store.list_flows()
        content = export_all_flows_md(flows)
        if args.output:
            open(args.output, "w", encoding="utf-8").write(content)
            print(green(f"  Exported {len(flows)} flows → {args.output}"))
        else:
            print(content)
        return

    flow = store.get_flow(args.id)
    if not flow:
        print(red(f"  Flow '{args.id}' not found.")); sys.exit(1)

    fmt = args.format.lower()
    content = {
        "curl":     lambda: export_curl(flow),
        "python":   lambda: export_python(flow),
        "markdown": lambda: flow.to_markdown(),
        "md":       lambda: flow.to_markdown(),
        "json":     lambda: json.dumps(flow.to_dict(), indent=2),
    }.get(fmt, lambda: None)()

    if content is None:
        print(red(f"  Unknown format: {fmt}  (curl|python|markdown|json)")); sys.exit(1)

    if args.output:
        open(args.output, "w", encoding="utf-8").write(content)
        print(green(f"  Exported → {args.output}"))
    else:
        print(content)


# ─── tokens ───────────────────────────────────────────────────────────────────

def cmd_tokens(args):
    store   = Store()
    tokens  = store.list_tokens()
    if not tokens:
        print(dim("  No tokens tracked yet.")); return

    tracker = TokenTracker(store)
    events  = tracker.detect_refresh_flow(store.list_flows())

    print(bold(f"\n  {len(tokens)} token(s)\n"))
    print(f"  {'ID':8} {'TYPE':10} {'DOMAIN':25} {'OK':3} {'SRC':8} {'CREATED'}")
    print("  " + "─" * 80)
    for t in tokens:
        ts  = datetime.fromtimestamp(t.created_at).strftime("%H:%M:%S")
        ok  = green("✓") if t.is_active else red("✗")
        val = t.value[:14] + "..." if len(t.value) > 14 else t.value
        print(f"  {cyan(t.id):8}  {t.token_type:10}  {t.domain[:23]:25}  {ok}   {dim(t.source_flow_id):8}  {dim(ts)}  {dim(val)}")

    if events:
        print(bold("\n  Refresh Events:"))
        for ev in events:
            print(f"    {yellow('↺')} {ev['description']}")
    print()


# ─── clear ────────────────────────────────────────────────────────────────────

def cmd_clear(args):
    if not args.yes:
        if input("  Clear all flows and tokens? [y/N] ").strip().lower() != "y":
            print("  Cancelled."); return
    store = Store()
    store.clear_flows()
    open(Store.TOKENS_JSON, "w").write("[]")
    print(green("  All data cleared."))


# ─── summary ──────────────────────────────────────────────────────────────────

def cmd_summary(args):
    store  = Store()
    flows  = store.list_flows()
    tokens = store.list_tokens()
    store.write_session_summary(flows, tokens)
    _, edges = FlowBuilder(store).correlate_all()
    print(bold("\n  Session Summary\n"))
    print(f"  Flows:   {len(flows)}")
    print(f"  Tokens:  {len(tokens)}")
    print(f"  Edges:   {len(edges)}")
    print(f"  Files:   {Store.FLOWS_MD_DIR}{os.sep}")
    print(f"           {store.SESSION_MD}")
    print()


# ─── cert ─────────────────────────────────────────────────────────────────────

def cmd_cert(args):
    print(bold("\n  Certificate Setup\n"))
    print("  1. Start: python run.py start --port 8888")
    print("  2. Set browser proxy → 127.0.0.1:8888")
    print("  3. Visit http://mitm.it  → download cert for your OS\n")
    print(dim("  Windows: double-click .cer → Install → Local Machine → Trusted Root CAs"))
    print(dim("  macOS:   Keychain Access → import → set Trust to Always"))
    print(dim("  Linux:   sudo cp cert.pem /usr/local/share/ca-certificates/ && update-ca-certificates"))
    print(dim(f"\n  Cert location:  %USERPROFILE%\\.mitmproxy\\  (Windows)"))
    print(dim(f"                  ~/.mitmproxy/              (macOS/Linux)"))
    print()


# ─── parser + main ────────────────────────────────────────────────────────────

def build_parser():
    p = argparse.ArgumentParser(
        prog="flowrec",
        description="flowrec — Local HTTPS API Flow Recorder",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Commands:
              python run.py start    [--port 8888] [--host 127.0.0.1] [--quiet]
              python run.py list     [--intent LOGIN] [--method POST] [--status 2]
              python run.py show     <id>
              python run.py export   <id|all>  [--format curl|python|markdown|json] [-o file]
              python run.py graph    [--json]
              python run.py tokens
              python run.py summary
              python run.py clear    [-y]
              python run.py cert
        """),
    )
    sub = p.add_subparsers(dest="command", metavar="command")

    s = sub.add_parser("start");  s.add_argument("--port", type=int, default=8080)
    s.add_argument("--host", default="127.0.0.1"); s.add_argument("--quiet", action="store_true")
    s.add_argument("--ssl-insecure", action="store_true")

    s = sub.add_parser("list");   s.add_argument("--intent"); s.add_argument("--host")
    s.add_argument("--method");   s.add_argument("--status")

    s = sub.add_parser("show");   s.add_argument("id")
    s = sub.add_parser("graph");  s.add_argument("--json", action="store_true")

    s = sub.add_parser("export"); s.add_argument("id"); s.add_argument("--format", default="curl")
    s.add_argument("--output", "-o")

    sub.add_parser("tokens")
    s = sub.add_parser("clear");  s.add_argument("--yes", "-y", action="store_true")
    sub.add_parser("summary")
    sub.add_parser("cert")

    return p


def main():
    p    = build_parser()
    args = p.parse_args()
    dispatch = {
        "start": cmd_start, "list": cmd_list, "show": cmd_show,
        "graph": cmd_graph, "export": cmd_export, "tokens": cmd_tokens,
        "clear": cmd_clear, "summary": cmd_summary, "cert": cmd_cert,
    }
    if not args.command:
        p.print_help(); return
    dispatch[args.command](args)
