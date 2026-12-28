"""First-test benchmark: Aksir-generated shop vs hand-written baseline.

Measures artifact size, RSS after warmup, and GET latency on the same machine.
Agent-token cost is reported as a source-size proxy (bytes an agent
must emit) and labelled as such; a real agent run is still owed.
"""

from __future__ import annotations

import json
import os
import pathlib
import statistics
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

from aksir.codegen import build          # noqa: E402
from aksir.parser import parse           # noqa: E402


def _rss_kb(pid: int) -> int | None:
    status = pathlib.Path(f"/proc/{pid}/status")
    if not status.exists():
        return None
    for line in status.read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    return 0


def _measure(cwd: pathlib.Path, port: int, tmp: str) -> dict:
    env = {**os.environ, "AKSIR_TOKEN_ADMIN": "local-test", "PORT": str(port),
           "AKSIR_DB": str(pathlib.Path(tmp) / f"bench{port}.db")}
    proc = subprocess.Popen(["node", "server.ts"], cwd=cwd, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.time() + 10
        while True:
            try:
                urllib.request.urlopen(f"http://localhost:{port}/products",
                                       timeout=1)
                break
            except Exception:
                if time.time() > deadline:
                    raise
                time.sleep(0.2)
        req = urllib.request.Request(
            f"http://localhost:{port}/products",
            data=json.dumps({"name": "Kopi", "price": 15000}).encode(),
            headers={"content-type": "application/json", "authorization": "Bearer local-test"})
        urllib.request.urlopen(req).read()
        # Fail before comparing timing if the two implementations drift.
        def get(query=""):
            with urllib.request.urlopen(f"http://localhost:{port}/products"+query,timeout=5) as r:
                return json.load(r)

        page = get()
        if (not isinstance(page,dict) or page.get("total") != 1
                or set(page["data"][0]) != {"id","name","price"}
                or page["data"][0]["name"] != "Kopi"):
            raise ValueError(f"unexpected list contract from {cwd.name}")
        with sqlite3.connect(env["AKSIR_DB"]) as conn:
            conn.executemany("INSERT INTO product(id,name,price) VALUES (?,?,?)",
                             [(str(i),f"Item {i}",i) for i in range(1,10000)])
        conn.close()
        check = get("?limit=3&offset=200")
        if (check["total"],len(check["data"]),check["data"][0]["name"]) != (10000,3,"Item 200"):
            raise ValueError("pagination mismatch")
        if get("?q=kOpI")["total"] != 1:
            raise ValueError("search mismatch")
        for _ in range(20):
            get()
        rss = _rss_kb(proc.pid)
        lat = []
        for _ in range(100):
            t0 = time.perf_counter()
            urllib.request.urlopen(f"http://localhost:{port}/products").read()
            lat.append((time.perf_counter() - t0) * 1000)
        lat.sort()
        return {"rows": 10000, "samples": 100, "post_warmup_rss_mb": round(rss / 1024, 1) if rss else None,
                "latency_p50_ms": round(statistics.median(lat), 2),
                "latency_p95_ms": round(lat[int(len(lat) * 0.95) - 1], 2)}
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def main() -> dict:
    graph = parse((ROOT / "examples/shop.aks").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as tmp:
        dist = pathlib.Path(tmp) / "dist"
        build(graph, str(dist))
        aksir = _measure(dist, 8795, tmp)
        baseline = _measure(ROOT / "benchmarks/baseline", 8796, tmp)
        aksir["artifact_bytes"] = sum(
            (dist / f).stat().st_size for f in ("server.ts", "index.html"))
    baseline["artifact_bytes"] = sum(
        (ROOT / "benchmarks/baseline" / f).stat().st_size
        for f in ("server.ts", "index.html"))
    aksir_src = (ROOT / "examples/shop.aks").stat().st_size
    patch_src = (ROOT / "examples/add-search.patch.json").stat().st_size
    baseline_src = baseline["artifact_bytes"]
    return {
        "aksir_generated": aksir,
        "handwritten_baseline": baseline,
        "agent_source_proxy_bytes": {
            "aksir_create_app": aksir_src,
            "aksir_patch_add_search": patch_src,
            "baseline_create_app": baseline_src,
            "note": "source-size proxy, not a measured agent token run",
        },
    }


if __name__ == "__main__":
    print(json.dumps(main(), indent=2))
