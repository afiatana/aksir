# Aksir

**Describe your data once. Generate CRUD APIs and forms from one graph.**

Aksir is a small intermediate language for AI coding agents. Describe
entities, access rules, routes and forms in a text graph. Check the graph,
preview changes and generate a backend, a browser UI and client contracts.

> Alpha. Review generated code and test migrations before deployment.
> Version 0.5.0 requires explicit write permissions and idempotency keys
> for operations that invoke a mutating port. Review the upgrade notes.

## Try the examples

Run these examples from the [repository](https://github.com/afiatana/aksir)
root with Python 3.10+ and Node 24+. See the [upgrade notes](https://github.com/afiatana/aksir/blob/main/CHANGELOG.md)
before regenerating an existing project.

~~~sh
python -m aksir check examples/shop-crud.aks --json
python -m aksir patch examples/shop.aks examples/add-search.patch.json --dry-run --json
python -m aksir build examples/shop-crud.aks --out dist
python -m aksir check examples/orders.aks --json
python -m aksir simulate examples/robot.aks --missing-at 3 --json
python -m aksir build examples/shop-wasm.aks --target wasm --out dist-wasm
~~~

Run the Node server with **node dist/server.ts** and open http://localhost:8787/.
The shop list is public. To create, edit or delete products, set
AKSIR_TOKEN_ADMIN to a randomly generated secret in the server environment
before starting, and enter it in the page's access field. Keep the database
outside the build tree. Deploy index.html alongside server.ts or host.mjs.
For an example with no public data routes see [private mode](https://github.com/afiatana/aksir/blob/main/docs/private-mode.md).

### Storage and external operations

- [Orders](examples/orders.aks) links customers, orders and line items.
  A field such as `customerId: Customer` stores a UUID. TypeScript and
  native Rust enforce the relationship in SQLite and restrict deletion.
  Request `?include=parents` for a joined read. A POST can create related
  parents in the same transaction when their permissions allow it.
- [Port retries](docs/operations.md) require an Idempotency-Key for
  non-GET ports. Reconcile unknown results before creating a new operation.
  See the [Midtrans Sandbox exercise](docs/operations.md#midtrans-sandbox).
- WASM is an in-memory target. Graphs with secret or pii fields, foreign
  keys, external port calls or custom functions fail before generation.
- Optional tools now install separately. See [Guard](plugins/guard/README.md)
  and [Quantum](plugins/quantum/README.md) for standalone commands.

### Agent workflow

- The [compiler guide](https://github.com/afiatana/aksir/blob/main/llms.txt) covers graph edits. Use the [specification](https://github.com/afiatana/aksir/blob/main/docs/graph-ir-spec.md#full-stack-development-revision)
  for UI bindings, budgets and storage. The generated client accepts
  per-call baseUrl, fetch, token or getToken options.
- In-place patch writers coordinate with a .lock file and check the current
  hash before replacement. Choose a new output path when making a copy.
  Provenance is appended separately after the graph has been saved.

## Install (v0.5.0 alpha)

```sh
pip install aksir     # PyPI: full CLI
cargo install aksir   # crates.io: Rust parser/checker subset
npm install -g @layardigital/aksir  # npm: full CLI (needs Python >= 3.10)
```

The unscoped npm name `aksir` is blocked by npm's name-similarity rule
(too similar to aegir/kasir), so the npm package is scoped.

## What exists today

- **One semantic graph, patched by agents.** Typed nodes with stable IDs;
  delta patches per node against content hashes, with a provenance trail
  (`aksir explain`) recording which agent changed what and why.
- **Static checks.** Capabilities (whitelist; typos are errors), secret/pii
  data flow to UI and egress ports, and composed CPU and token budgets are checked
  at build time with machine-readable diagnostics. Budgets are **not**
  enforced at runtime yet — there is no scheduler quota or deadline.
- **Auth.** GET defaults to public. Every write must explicitly declare
  `auth { admin, editor }`, `auth { any }` or the standalone keyword `public`.
  POST, PUT, PATCH and DELETE on entities with secret or pii fields require authentication.
  To set or clear a sensitive field, the endpoint must explicitly list
  `admin` and the caller must authenticate as admin. SQLite PUT and PATCH
  preserve omitted private fields. Use `aksir build app.aks --out dist
  --admin-contracts private-contracts` for privileged OpenAPI, MCP and
  client files. Keep that directory private. UI and default contracts omit
  sensitive fields. Read the [write rules](docs/graph-ir-spec.md#sensitive-writes).
  Generated servers check
  `Authorization: Bearer <token>` against env `AKSIR_TOKEN_<ROLE>` with
  constant-time comparison: 401 missing/invalid, 403 wrong role, and 503
  fail-closed when a declared role's token env is not configured — never
  silently public. The default uses one shared token per role. TypeScript can also isolate users with expiring credentials. Example: `examples/shop-auth.aks`.
- **Codegen.** TypeScript (Node, zero dependencies), native Rust
  (zero crates), and WASM targets from the same graph: list/create APIs
  (full CRUD: GET list/single, POST, PUT, PATCH, DELETE on `{id}`
  paths, paginated lists), one page per UI node, SQLite schema with additive
  startup migration and indexed IDs, typed interop ports with
  HTTP(S) invocation on TS and Rust (system curl), plus OpenAPI, MCP tool definitions, and a
  typed client. Generated servers size-cap and strictly type-validate
  request bodies and answer 500 instead of dying on handler errors.
- **Custom-logic escape hatch.** A typed `fn` node points at
  hand-written TypeScript (`fn applyDiscount ./handlers.ts#applyDiscount
  <- ProductPublic -> ProductPublic`); an api `uses` it like a port.
  The fn receives only the public projection (secret/pii never cross)
  plus ctx, its return value is validated against the declared output
  projection and merged before the write, and throw/timeout/invalid
  output answers 502 with no partial write. Fn caps must be a subset
  of the api's caps and cpu composes api->fn, so the hatch does not
  bypass capability or budget checks — but caps do not sandbox the
  code at runtime. TypeScript target only; Rust/WASM builds refuse fn
  nodes clearly. Module paths are relative to the generated
  `server.ts` and the build copies nothing. Example:
  `examples/shop-discount.aks` + `examples/handlers.ts`.
- **Robotics envelope simulation.** Declared sensor/actuator limits and
  control-loop safety envelopes are checked and simulated in a
  deterministic digital twin. This is simulation, not safety
  certification; there is no ROS 2 adapter yet.
- **Agent tooling.** [`llms.txt`](https://github.com/afiatana/aksir/blob/main/llms.txt) is one compact file an LLM can
  read to write correct `.aks` first try (every example in it is tested);
  [`docs/grammar.ebnf`](https://github.com/afiatana/aksir/blob/main/docs/grammar.ebnf) is the formal grammar;
  `aksir check --json` reports all parse errors in one pass with line
  numbers and repair hints, and checker diagnostics carry node lines.
  `aksir mcp` serves the same operations over MCP (below).

## MCP server

`aksir mcp` is a zero-dependency stdio MCP server (JSON-RPC 2.0,
newline-delimited) so agents can work in-band instead of shelling out:
`aksir_llms` (returns the syntax guide), `aksir_check`,
`aksir_budget`, `aksir_patch` (with `dry_run`), `aksir_explain`, and
`aksir_build`. Results are structured JSON; protocol errors are
JSON-RPC error objects, tool failures are `isError` results carrying
diagnostics the agent can repair. Tools only touch paths the caller
passes; no shell is invoked.

Client config (Claude Code, or any MCP client using `mcpServers`):

```json
{
  "mcpServers": {
    "aksir": { "command": "aksir", "args": ["mcp"] }
  }
}
```

Claude Code one-liner: `claude mcp add aksir -- aksir mcp`.

## Roadmap (not implemented)

- Self-service accounts, password login, sessions, OAuth/OIDC and automatic token rotation.
- Real-app basics beyond CRUD: custom constraints, joins, advanced filtering/sorting, path parameters other than `{id}`.
- Runtime budget enforcement, realtime channels, ROS 2/DDS/MQTT
  adapters, GPU/VRAM budget algebra, destructive/rename migrations,
  and formal proof for critical modules.

## Why another language for AI?

Existing AI-native languages optimize one axis each: token-minimal syntax,
agent orchestration, or formal proof. Aksir is built around three things
together: one graph agents patch instead of rewriting files, budgets and
capabilities checked by the compiler, and tiered contracts (static checks
first; simulation and proof only where critical). Typed ports let Aksir
sit beside Laravel, React, Rust, or Python instead of replacing them.

## Sketch

```aks
aksir 1
app shop budget { ram: 128mb, cpu: 50ms/req, token: $0.01/req }
entity Product { id: uuid, name: str(1..120), price: money }
api listProducts GET /products -> [Product] cap { db.read }
api createProduct POST /products <- Product -> Product auth { admin } cap { db.write }
ui productsPage /shop list Product fields { name, price } form createProduct cap { api.read, api.write }
```

```sh
aksir check --json   # machine-readable diagnostics for agents
aksir patch          # apply an agent delta patch to the graph
aksir budget         # resource budget report
aksir build          # emit backend, frontend, and edge targets
aksir explain        # why a node exists: provenance trail per node
```

## Phases

- Phase 0 — name, license, Graph IR specification
- Phase 1 — IR checker: types, effects, capabilities, budgets; delta patches
- Phase 2 — codegen TypeScript (backend + frontend) and Rust/WASM (backend),
  with public reproducible benchmarks
- Phase 3 — interop ports: embed in existing stacks, SDK/OpenAPI/MCP output,
  server-side port invocation (v0.2.0); `aksir explain` provenance trail (v0.2.0)
- Phase 4 — edge/robotics profile: safety envelopes + simulation done;
  ROS 2 adapter and hardware-in-the-loop still roadmap

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
