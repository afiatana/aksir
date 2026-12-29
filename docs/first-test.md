# Aksir First Test — the gate

The first test decides whether Aksir's thesis survives contact with reality.
Per the maintainer's decision (27 December 2026), the `aksir.dev` domain is
purchased only after this test passes. Package names on PyPI/npm/crates.io
are claimed with the same release, not squatted empty.

## The test application

One `.aks` graph defines a small shop: `Product` entity, `listProducts` and
`createProduct` APIs, one UI page listing products with a create form.
Budgets and capabilities are declared in the graph (see
`graph-ir-spec.md` §2.3 for the sketch).

## Pass criteria — all four required

### 1. One graph, generated CRUD application
`aksir build` emits a backend (TypeScript API + SQLite) and a frontend from
the single graph. Both run: listing and creating a product works end to end
through the generated UI and API. Generated files carry the graph hash and
are never hand-edited during the test.

### 2. The checker bites
Three seeded violations are each rejected by `aksir check --json` with a
diagnostic naming the node and rule:
- a budget violation (composed CPU path exceeds the app bound),
- a capability violation (an API writes without declaring `db.write`),
- a data-flow violation (a `secret` field bound into the UI).
A checker that only accepts valid graphs proves nothing; rejection is the
product.

### 3. Delta patch locality
An agent adds one feature (e.g. `searchProducts`) via a delta patch against
the graph hash. The patch touches only the new/changed nodes, the checker
re-validates the whole graph, and the rebuilt system passes criterion 1
again. A stale-base patch is rejected atomically.

### 4. Public benchmark
Measured and published with rerunnable scripts, against a hand-written
TypeScript baseline implementing the same app:
- agent tokens to create the app, and to apply the criterion-3 patch,
- backend idle RAM and request latency (p50/p95) on the same machine,
- generated artifact size.
Aksir does not need to win every axis. It must report every axis honestly.
Losing a benchmark is data; hiding one is disqualifying.

## Failure handling

If a criterion fails, the failure, its cause, and the design change it
forces are recorded in this repository before any retry. The domain stays
unpurchased until all four pass in one run.
