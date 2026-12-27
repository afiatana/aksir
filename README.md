# Aksir

**AI writes one graph. Aksir builds the whole system, on budget.**

Aksir (*aksara* + IR) is an AI-native intermediate language: agents patch one
semantic graph, the compiler enforces capability, safety, and resource
budgets, and codegen emits backend, frontend, and edge/robotics targets that
run light on CPU, GPU, and low-memory devices.

> Status: design phase. Nothing here is production-ready yet. Benchmarks,
> not claims, will decide what Aksir is good at.

## Install (v0.2.0 alpha)

```sh
pip install aksir     # PyPI: full CLI
cargo install aksir   # crates.io: Rust parser/checker subset
```

npm package is prepared but not yet published (registry account pending).

## Why another language for AI?

Existing AI-native languages optimize one axis each: token-minimal syntax,
agent orchestration, or formal proof. Aksir is built around three things
together:

1. **One semantic graph, patched by agents.** The source of truth is a graph
   of typed nodes with stable IDs. Agents send delta patches per node instead
   of rewriting files — fewer tokens, smaller diffs, localized repairs.
2. **Budgets as types.** CPU-ms, RAM-MB, VRAM, latency, energy, and token
   cost are declared per component, checked by the compiler, and enforced by
   the runtime scheduler across CPU, GPU, NPU, and edge devices.
3. **Tiered contracts.** Capabilities, data flow, and robotics safety
   envelopes are checked statically, property-tested, simulated in a digital
   twin, and formally proved only where it is critical.

From that one graph, Aksir emits the whole system: database schema and
migrations, backend API, frontend UI and state, realtime channels, and
edge/robotics adapters (ROS 2, DDS, MQTT). Typed ports generate SDKs,
OpenAPI, and MCP/A2A schemas so Aksir sits beside Laravel, React, Rust, or
Python instead of replacing them.

## Sketch

```aks
aksir 1
app shop budget { ram: 128mb, cpu: 50ms/req, token: $0.01/req }
entity Product { id: uuid, name: str, price: money }
api GET /products -> [Product] cap { db.read }
ui page /products list Product cap { api.read }
```

```sh
aksir check --json   # machine-readable diagnostics for agents
aksir patch          # apply an agent delta patch to the graph
aksir budget         # resource budget report
aksir build          # emit backend, frontend, and edge targets
aksir explain        # why a node exists: provenance trail per node
```

## Roadmap

- Phase 0 — name, license, Graph IR specification
- Phase 1 — IR checker: types, effects, capabilities, budgets; delta patches
- Phase 2 — codegen TypeScript (backend + frontend) and Rust/WASM (backend),
  with public reproducible benchmarks
- Phase 3 — interop ports: embed in existing stacks, SDK/OpenAPI/MCP output,
  server-side port invocation (v0.2.0); `aksir explain` provenance trail (v0.2.0)
- Phase 4 — edge/robotics profile, ROS 2 adapter, safety envelopes, simulation

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
