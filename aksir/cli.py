"""aksir CLI prototype: check and budget. Build/patch come later."""

from __future__ import annotations

import argparse
import json
import sys

from .checker import budget_report, check
from .codegen import build as codegen_build
from .parser import ParseError, parse


def _load(path: str):
    with open(path, encoding="utf-8") as fh:
        return parse(fh.read())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="aksir")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("check", "budget", "build"):
        p = sub.add_parser(name)
        p.add_argument("file")
        p.add_argument("--json", action="store_true")
        if name == "build":
            p.add_argument("--out", default="dist")
    args = ap.parse_args(argv)

    try:
        graph = _load(args.file)
    except (OSError, ParseError) as exc:
        diag = {"code": "AKS-PARSE-001", "node": None, "rule": str(exc),
                "repair": "fix the .aks source"}
        print(json.dumps({"ok": False, "diagnostics": [diag]}, indent=2)
              if args.json else f"error: {exc}")
        return 2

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
        files = codegen_build(graph, args.out)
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
