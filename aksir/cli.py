"""aksir CLI prototype: check and budget. Build/patch come later."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

from .checker import budget_report, check
from .codegen import build as codegen_build
from .codegen_rust import build_rust
from .codegen_wasm import build_wasm
from .parser import ParseError, parse
from .patch import PatchError, apply_patch, serialize
from .simulate import simulate


def _load(path: str):
    with open(path, encoding="utf-8") as fh:
        return parse(fh.read())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="aksir")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("check", "budget", "build", "patch", "simulate"):
        p = sub.add_parser(name)
        p.add_argument("file")
        p.add_argument("--json", action="store_true")
        if name == "build":
            p.add_argument("--out", default="dist")
            p.add_argument("--target", default="ts", choices=["ts", "rust", "wasm"])
        if name == "patch":
            p.add_argument("patch_file")
            p.add_argument("--out", required=True)
    args = ap.parse_args(argv)

    try:
        graph = _load(args.file)
    except (OSError, ParseError) as exc:
        diag = {"code": "AKS-PARSE-001", "node": None, "rule": str(exc),
                "repair": "fix the .aks source"}
        print(json.dumps({"ok": False, "diagnostics": [diag]}, indent=2)
              if args.json else f"error: {exc}")
        return 2

    if args.cmd == "patch":
        try:
            with open(args.patch_file, encoding="utf-8") as fh:
                patch = json.load(fh)
            new = apply_patch(graph, patch)
        except (OSError, ValueError, PatchError, ParseError) as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2)
                  if args.json else f"patch rejected: {exc}")
            return 1
        pathlib.Path(args.out).write_text(serialize(new), encoding="utf-8")
        print(json.dumps({"ok": True, "base": graph.hash,
                          "graph_hash": new.hash, "out": args.out,
                          "provenance": patch["provenance"]}, indent=2)
              if args.json else f"patched -> {args.out} ({new.hash[:19]}...)")
        return 0

    if args.cmd == "simulate":
        diags = check(graph)
        if diags:
            print(json.dumps({"ok": False, "diagnostics": diags}, indent=2)
                  if args.json else "simulation refused: checker "
                  "diagnostics must be fixed first")
            return 1
        result = simulate(graph)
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
        builder = {'rust': build_rust, 'wasm': build_wasm}.get(args.target, codegen_build)
        files = builder(graph, args.out)
        print(json.dumps({"ok": True, "graph_hash": graph.hash,
                          "out": args.out, "files": files}, indent=2)
              if args.json else
              f"built {', '.join(files)} -> {args.out} (graph {graph.hash[:19]}...)")
        return 0
    if args.json:
        print(json.dumps({"ok": not diags, "graph_hash": graph.hash,
                          "nodes": len(graph.nodes),
                          "diagnostics": diags}, indent=2))
    elif diags:
        for d in diags:
            print(f"{d['code']} {d['node']}: {d['rule']}\n  repair: {d['repair']}")
    else:
        print(f"ok: {len(graph.nodes)} nodes, graph {graph.hash[:19]}...")
    return 1 if diags else 0


if __name__ == "__main__":
    sys.exit(main())
