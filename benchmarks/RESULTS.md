# Benchmark results — first test

Run: 27 December 2026, Linux VM, Node 24, `python3 benchmarks/run.py`.
Same shop app both sides; generated artifact vs hand-written baseline in
`benchmarks/baseline/`. Rerun the script to reproduce; numbers will move
with hardware.

| Axis | Aksir-generated | Hand-written baseline |
|---|---|---|
| Idle RSS | 89.0 MB | 82.4 MB |
| GET /products p50 | 0.73 ms | 0.82 ms |
| GET /products p95 | 1.11 ms | 1.16 ms |
| Artifact size (server + UI) | 6,123 B | 3,503 B |
| Source an agent emits to create the app | 444 chars (`.aks`) | 3,503 chars |
| Source to add a search endpoint | 389 chars (delta patch) | edit of the full source |

Honest reading:

- **Latency is a wash.** Both are the same Node runtime doing the same work.
- **Aksir loses on artifact size and idle RSS today.** The generated server
  embeds the full graph model as config JSON; a leaner emitter (only the
  routes/fields actually used, no pretty-printing) is the obvious fix and
  is not done yet.
- **The agent-source axis is a proxy, not a token measurement.** 444 vs
  3,503 characters is what an agent must emit to create the app, and a
  delta patch is smaller still, but no LLM was run to count real tokens,
  retries, or repair rounds. That measurement is still owed before the
  first-test gate can be called fully passed.
