# Development snapshot

The current runner verifies the list envelope, search and pagination before
timing GETs. One local WSL Ubuntu run using Node 24.14, 10,000 products,
20 warm-up requests and 100 samples produced the following observations.

| Metric | Generated shop | Hand-written baseline |
|---|---:|---:|
| Post-warm-up RSS | 87.5 MiB | 81.2 MiB |
| GET median | 1.83 ms | 1.71 ms |
| GET p95 | 2.98 ms | 2.65 ms |
| Combined server.ts and index.html | 22,945 bytes | 4,412 bytes |

Loading index.html from disk once at startup removed a second copy of the
page from the generated server. This reduced the two files together from
41,576 bytes in an earlier development build to 22,945 bytes. Ship them
together. The baseline has fewer features. Latencies varied between runs.
There is no demonstrated latency or model token saving from this change.

The following historical results use an older runner and application.
Run the current benchmark with python3 benchmarks/run.py on Linux.

# Historical benchmark results — first test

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

## Native Rust target (27 December 2026)

`aksir build --target rust` emits a single-file, zero-crate Rust program
(std TcpListener + FFI to system libsqlite3) from the same graph.
Compiled with `rustc -O -C strip=symbols`, verified end to end
(POST/GET/UI/422, secret field absent):

| Axis | Rust target | TypeScript target | Hand-written baseline |
|---|---|---|---|
| Idle RSS | **4.2 MB** | 82.0–82.4 MB | 82.3–82.4 MB |
| Binary / artifact | 462 KB binary | 3,078 B source | 3,503 B source |
| GET latency (curl, 20 req) | p50 ~0.41 ms, p95 ~0.54 ms | p50 0.75–0.83 ms | p50 0.74–1.12 ms |

Idle RAM drops ~20x below the Node floor. Honest limits: single-threaded
accept loop, minimal JSON handling for the generated shapes only, links
the system libsqlite3 (not fully static), Linux-tested only. WASM and
cross-compiled edge builds are the next step, not yet done.

## WASM target (27 December 2026)

`aksir build --target wasm` emits a wasm32 module (whole backend core:
routing, validation, secret exclusion, in-memory store) plus a
zero-dependency host. Compiled
`rustc --target wasm32-unknown-unknown -O -C opt-level=z -C lto=fat
-C panic=abort -C strip=symbols --crate-type cdylib`, verified end to
end through the host (POST/GET/UI/422, secret absent):

- Module size: **72,719 B**; linear memory at instantiation: **1.1 MB**.
- The Node host process RSS was ~66 MB - the host dominates, not the
  module. On a browser, edge runtime, or embedded WASM host there is no
  Node floor; that portability is the point of this target.
- Honest limits: in-memory store only (persistence is a Phase 3 host
  port), deterministic content-derived ids (no RNG in bare wasm32;
  unguessable ids need a host port), single instance.

## Cold-start multi-trial agent tokens (28 December 2026)

Protocol: fresh API conversation per trial, only the task prompt (Aksir arm
includes the syntax cheat sheet; its input tokens are counted). Same shop
task both arms, temperature 0, validation by running the result
(POST/GET, secret absent), max 2 repair rounds feeding the exact error
back, all tokens incl. repairs from provider usage. Free OpenRouter
models only: 5 of 7 probed were blocked (429 upstream rate-limit:
intellect-4, glm-5.3, gemma-4-31b, gemma-4-26b; 404: nemotron-3-ultra).
Two models ran, 3 trials per arm each (12 trials).

| Model | Arm | Success | Median input | Median output | Median total |
|---|---|---|---|---|---|
| nemotron-3.5-lightning:free | Aksir | 2/3 | 1,170 | 7,409 | 8,579 |
| nemotron-3.5-lightning:free | TS baseline | 2/3 | 240 | 9,803 | 10,043 |
| flint-v1.1:free | Aksir | 3/3 | 300 | 3,077 | 3,377 |
| flint-v1.1:free | TS baseline | 2/3 | 217 | 10,704 | 10,921 |

Per-trial totals (success only): nemotron Aksir 10,340 / 6,817 vs
baseline 9,657 / 10,429; flint Aksir 3,903 / 3,200 / 3,377 vs baseline
10,457 / 11,385. Failures: nemotron Aksir 1 (missing magic header after
repairs, 10,683 tokens spent); baseline 1 per model (single code block
instead of two files, 30,465 and 25,081 tokens spent).

Honest reading:

- **Direction supported, magnitude model-dependent.** Median total tokens
  were ~15% lower with Aksir on nemotron and ~69% lower on flint.
  Output tokens were lower on both (~24% and ~71%).
- **Reasoning verbosity dominates.** Both free models emit thousands of
  reasoning tokens per round; the .aks source itself is ~100 tokens.
  Savings come mostly from shorter generation + fewer repair rounds, not
  from source size alone.
- **Cheat sheet costs input** (300 vs 217 prompt tokens on flint; more
  after repair rounds re-send history). Still small vs output savings.
- **Aksir failure mode is syntax**: duplicate api node names and missing
  magic header cost repair rounds on nemotron. A better cheat sheet
  (distinct endpoint names example) or parser repair hints would cut this.
- Small n (3/arm/model), free-tier models only, one task shape. Do not
  quote a single percentage; quote the range with model named, or rerun
  on stronger models before a public claim.
