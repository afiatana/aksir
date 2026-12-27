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

## Agent token measurement (real run, 27 December 2026)

Protocol: two isolated agents, same model, same shop task spec, each must
prove the result runs (POST/GET, secret field absent), max 3 repair rounds.
Arm A writes `.aks` (prompt includes the syntax cheat sheet) and runs
`aksir check` + `aksir build`. Arm B writes hand-written TypeScript
(`server.ts` + `index.html`, Node 24, no dependencies). Token counts are
the runtime's recorded usage per agent, not estimates. Both arms succeeded
in 1 round, no repairs.

| Arm | Input tokens | Output tokens | Total |
|---|---|---|---|
| A — Aksir `.aks` | 473,531 | 703 | 474,234 |
| B — hand-written TypeScript | 790,126 | 1,368 | 791,494 |

Aksir used ~40% fewer total tokens and ~49% fewer output tokens in this
single trial. Caveats, stated plainly: one trial only; both agents inherit
the same large conversation context, which inflates input tokens on both
sides and makes the absolute numbers unrepresentative of a cold start;
the difference is driven by fewer/larger tool interactions on the Aksir
side and the much smaller source the agent must emit (444 chars vs
3,110 bytes of TypeScript/HTML in this run). A cold-start, multi-trial,
multi-model measurement is still owed before quoting a token-saving
percentage publicly.

## Optimization pass (27 December 2026, maintainer directive)

The emitter was rewritten from a generic config-driven runtime to
specialized per-route handlers: no embedded graph model, no generic
validator, only the routes/columns/checks the graph uses, UI read once at
startup. Three reruns of `benchmarks/run.py`:

| Axis | Before | After | Baseline |
|---|---|---|---|
| Artifact size | 6,123 B | **3,078 B** | 3,503 B |
| Idle RSS | 89.0 MB | **82.0–82.4 MB** | 82.3–82.4 MB |
| GET p50 / p95 | 0.73 / 1.11 ms | 0.75–0.83 / 1.03–1.45 ms | 0.74–1.12 / 1.34–1.50 ms |

Artifact size now beats the hand-written baseline. Idle RSS is at parity
because both sides sit on the Node runtime floor (~82 MB); going below it
requires the Phase 2 Rust/WASM or native target, not emitter tuning.
That is the honest next lever for "light on low-memory devices".
