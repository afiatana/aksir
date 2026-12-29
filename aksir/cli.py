"""aksir CLI: check, budget, build, patch, simulate, explain, mcp."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .interop import emit_interop

from . import __version__
from .checker import budget_report, check
from .codegen import build as codegen_build
from .codegen_rust import build_rust
from .codegen_wasm import build_wasm
from .parser import ParseError, parse
from .patch import rejection, PatchError, apply_patch
from .explain import (explain_graph, explain_node, read_provenance,
                      patch_impact, save_patch, similar_ids)
from .simulate import simulate


def _load(path: str):
    with open(path, encoding="utf-8") as fh:
        return parse(fh.read())


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    ap = argparse.ArgumentParser(prog="aksir")
    ap.add_argument("--version", action="version", version=f"aksir {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("mcp", help="stdio MCP server (JSON-RPC, tools: "
                   "llms/check/budget/patch/explain/build)")
    for name in ("check", "budget", "build", "patch", "simulate", "explain"):
        p = sub.add_parser(name)
        p.add_argument("file")
        p.add_argument("--json", action="store_true")
        if name == "simulate":
            p.add_argument("--missing-at", type=int, help="simulate a sensor dropout at this step")
            p.add_argument("--steps", type=int, default=200)
        if name == "build":
            p.add_argument("--out", default="dist")
            p.add_argument("--admin-contracts", metavar="DIR",
                           help="emit privileged write-only contracts outside the public build")
            p.add_argument("--target", default="ts", choices=["ts", "rust", "wasm"])
        if name == "patch":
            p.add_argument("patch_file")
            p.add_argument("--out")
            p.add_argument("--dry-run", action="store_true")
        if name == "explain":
            p.add_argument("node", nargs="?")
    args = ap.parse_args(argv)

    if args.cmd == "mcp":
        from .mcp import serve
        return serve()

    try:
        graph = _load(args.file)
    except ParseError as exc:
        diags = exc.diagnostics()
        if args.json:
            print(json.dumps({"ok": False, "diagnostics": diags},
                             indent=2))
        else:
            for d in diags:
                print(f"{d['code']} line {d['line']}: {d['message']}\n"
                      f"  hint: {d['hint']}")
        return 2
    except OSError as exc:
        diag = {"code": "AKS-PARSE-001", "line": None, "node": None,
                "message": str(exc), "rule": str(exc),
                "hint": "check the file path", "repair": "check the file path"}
        print(json.dumps({"ok": False, "diagnostics": [diag]}, indent=2)
              if args.json else f"error: {exc}")
        return 2

    if args.cmd == "patch":
        try:
            with open(args.patch_file, encoding="utf-8") as fh:
                patch = json.load(fh)
            new = apply_patch(graph, patch)
            if not args.dry_run:
                if not args.out:
                    raise PatchError("specify --out or --dry-run")
                save_patch(args.file, args.out, graph, new, patch)
        except (OSError, ValueError, PatchError, ParseError, KeyError, AttributeError, TypeError) as exc:
            print(json.dumps(rejection(exc), indent=2)
                  if args.json else f"patch rejected: {exc}")
            return 1
        result = {"ok": True, "base": graph.hash, "graph_hash": new.hash,
                  "out": args.out, "dry_run": args.dry_run, "impact": patch_impact(graph, new),
                  "provenance": patch["provenance"]}
        print(json.dumps(result, indent=2) if args.json or args.dry_run else
              f"patched -> {args.out} ({new.hash[:19]}...)")
        return 0

    if args.cmd == "explain":
        entries = read_provenance(args.file)
        if args.node is None:
            info = explain_graph(graph, entries)
            if args.json:
                print(json.dumps(info, indent=2, sort_keys=True))
            else:
                kinds = ", ".join(f"{k}={v}" for k, v
                                  in info["nodes_by_kind"].items())
                print(f"graph {info['graph_hash']}")
                print(f"nodes: {info['nodes']} ({kinds})")
                print(f"app budget: {info['budget']['app_budget']}")
                print("budget unknown: "
                      f"{info['budget']['budget_unknown'] or 'none'}")
                prov = info["provenance"]
                print(f"provenance: {prov['entries']} patch(es) recorded")
                if prov["last_patch"]:
                    last = prov["last_patch"]
                    print(f"last patch: {last['timestamp']} "
                          f"{last['provenance']['agent']}: "
                          f"{last['provenance']['intent']}")
                else:
                    print("no provenance log yet; patches applied with "
                          "`aksir patch` are recorded next to the .aks file")
            return 0
        info = explain_node(graph, args.node, entries)
        if info is None:
            suggestions = similar_ids(graph, args.node)
            if args.json:
                print(json.dumps({"ok": False,
                                  "error": f"unknown node {args.node}",
                                  "similar": suggestions},
                                 indent=2, sort_keys=True))
            else:
                print(f"error: unknown node {args.node}")
                if suggestions:
                    print("similar: " + ", ".join(suggestions))
            return 1
        if args.json:
            print(json.dumps(info, indent=2, sort_keys=True))
        else:
            print(f"{info['node']} ({info['kind']})")
            print(f"  {info['line']}")
            print(f"  hash: {info['hash']}")
            print(f"  capabilities: {info['capabilities'] or 'none'}")
            print(f"  budget: {info['budget'] or 'none'}")
            for label, edges in (("edges out", info["edges_out"]),
                                 ("edges in", info["edges_in"])):
                text = ", ".join(f"{e['rel']} {e['node']}" for e in edges)
                print(f"  {label}: {text or 'none'}")
            if info["provenance"]:
                print("  provenance:")
                for h in info["provenance"]:
                    print(f"    {h['timestamp']} {h['op']} by {h['agent']} "
                          f"({h['tokens']} tokens): {h['intent']}")
            else:
                print("  provenance: none recorded (node predates the "
                      "log or no patch touched it)")
        return 0

    if args.cmd == "simulate":
        diags = check(graph)
        if diags:
            print(json.dumps({"ok": False, "diagnostics": diags}, indent=2)
                  if args.json else "simulation refused: checker "
                  "diagnostics must be fixed first")
            return 1
        result = simulate(graph, steps=args.steps, missing_at=args.missing_at)
        if "error" in result:
            print(json.dumps(result) if args.json else result["error"])
            return 1
        print(json.dumps(result, indent=2) if args.json else
              f"{result['loop']}: ok={result['ok']} "
              f"violations={result['violations']} "
              f"stopped_at={result['stopped_at']}")
        return 0 if result["ok"] else 1

    if args.cmd == "budget":
        report = budget_report(graph)
        print(json.dumps(report, indent=2) if args.json else
              f"app budget: {report['app_budget']}\n"
              f"budget unknown: {report['budget_unknown'] or 'none'}")
        return 0

    diags = check(graph)
    if args.cmd == "build":
        if diags:
            print(json.dumps({"ok": False, "diagnostics": diags}, indent=2)
                  if args.json else
                  "build refused: checker diagnostics must be fixed first")
            return 1
        if args.admin_contracts:
            public, private = Path(args.out).resolve(), Path(args.admin_contracts).resolve()
            if private.is_relative_to(public) or public.is_relative_to(private):
                message = "Admin contracts require a directory separate from the public build."
                print(json.dumps({"ok": False, "diagnostics": [
                    {"code":"AKS-AUTH-005","message":message}]}) if args.json else message)
                return 1
        builder = {'rust': build_rust, 'wasm': build_wasm}.get(args.target, codegen_build)
        try:
            files = builder(graph, args.out)
            if args.admin_contracts:
                emit_interop(graph, args.admin_contracts, admin=True)
        except ValueError as exc:
            diag = {"code": "AKS-FN-003", "node": None, "line": None,
                    "message": str(exc), "rule": str(exc),
                    "hint": "fn nodes build only on --target ts",
                    "repair": "fn nodes build only on --target ts"}
            diag = getattr(exc, "diagnostic", diag)
            print(json.dumps({"ok": False, "diagnostics": [diag]},
                             indent=2)
                  if args.json else f"build refused: {exc}")
            return 1
        print(json.dumps({"ok": True, "graph_hash": graph.hash,
                          "out": args.out, "files": files,
                          **({"admin_contracts":args.admin_contracts} if args.admin_contracts else {})}, indent=2)
              if args.json else
              f"built {', '.join(files)} -> {args.out} (graph {graph.hash[:19]}...)")
        return 0
    if args.json:
        print(json.dumps({"ok": not diags, "graph_hash": graph.hash,
                          "nodes": len(graph.nodes),
                          "diagnostics": diags}, indent=2))
    elif diags:
        for d in diags:
            where = f"line {d['line']} " if d.get("line") else ""
            print(f"{d['code']} {where}{d['node']}: {d['rule']}\n"
                  f"  repair: {d['repair']}")
    else:
        print(f"ok: {len(graph.nodes)} nodes, graph {graph.hash[:19]}...")
    return 1 if diags else 0


if __name__ == "__main__":
    sys.exit(main())
