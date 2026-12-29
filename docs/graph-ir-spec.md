# Aksir Graph IR Specification — v0.1 (draft)

Status: design draft, 27 December 2026. Nothing in this document is a
stability promise. Sections marked **MUST** are requirements for the first
implementation; everything else is open for RFC discussion.

## 1. Thesis

Aksir is not a language humans write. It is an intermediate representation
(IR) that AI agents write and patch, a compiler verifies, and code generators
turn into running systems.

The unit of source is one **semantic graph** per application. Backend API,
frontend UI, database schema, realtime channels, and edge/robotics adapters
are projections of that graph, never separate sources of truth.

Three properties distinguish Aksir and MUST be demonstrated by benchmark,
not asserted:

1. **Delta patches per node** — agents change one node at a time against a
   content hash, instead of rewriting files.
2. **Budgets as types** — CPU, RAM, VRAM, latency, energy, and token cost
   are declared, composed, and checked by the compiler.
3. **Tiered contracts** — capabilities and data flow are checked statically
   first; simulation and formal proof are reserved for critical modules.

## 2. The graph

### 2.1 Nodes

Every node MUST have a stable ID, a kind, and a content hash of its canonical
form. IDs are path-based and human-debuggable (`entity.Product`,
`api.listProducts`, `ui.productsPage`); identity survives edits, the hash
does not.

Node kinds in v0.1:

| Kind     | Meaning                                             |
|----------|-----------------------------------------------------|
| `app`    | Root: name, global budget, target profile           |
| `entity` | Persisted data shape; owns `field` nodes            |
| `field`  | Typed attribute with constraints                    |
| `api`    | One operation: input, output, effects, capability   |
| `ui`     | One screen/component bound to api/entity nodes      |
| `job`    | Scheduled or event-driven work                      |
| `port`   | Typed interop boundary to an external system        |
| `policy` | Capability, budget, or safety rule other nodes cite |

Robotics/edge node kinds (`sensor`, `actuator`, `control-loop`) are reserved
for the edge profile and are out of scope for v0.1.

### 2.2 Edges

Edges are typed and directed: `reads`, `writes`, `calls`, `renders`,
`emits`, `depends-on`, `governed-by`. The compiler MUST reject an edge whose
endpoint kinds cannot legally connect (for example, a `ui` node writing an
`entity` directly — writes go through an `api` node so capability and budget
checks have a choke point).

### 2.3 Canonical form

The graph MUST serialize deterministically: nodes sorted by ID, fields sorted
by name, no insignificant whitespace, UTF-8, LF line endings. Two agents
producing the same graph MUST produce byte-identical canonical form and
therefore the same hash. This is what makes delta patches, caching, and
provenance possible.

The `.aks` surface syntax is a projection of the canonical graph for agent
convenience. The graph, not the text, is the source of truth. Every `.aks`
file MUST start with the magic header `aksir 1` so tools can distinguish it
from other formats using the `.aks` extension.

```aks
aksir 1
app shop budget { ram: 128mb, cpu: 50ms/req, token: $0.01/req }
entity Product { id: uuid, name: str(1..120), price: money }
api listProducts GET /products -> [Product] cap { db.read }
api createProduct POST /products <- Product -> Product auth { admin } cap { db.write }
ui productsPage /products list Product form createProduct cap { api.read, api.write }
```

## 3. Types

Primitive types: `bool`, `int`, `float`, `decimal`, `money`, `str(min..max)`,
`uuid`, `time`, `bytes`, `enum(...)`, lists `[T]`, optionals `T?`, and
references to `entity` nodes. Constraints (range, length, uniqueness,
required) are part of the type and MUST be enforced identically in generated
database schema, API validation, and UI forms — one declaration, three
enforcements, no drift.

## 4. Capabilities and effects

Every `api`, `job`, and `ui` node declares the capabilities it needs
(`db.read`, `db.write`, `net.egress`, `fs.read`, `device.actuate`, …) and
the effects it performs. Rules:

- A node MUST NOT use a capability it did not declare. Undeclared use is a
  compile error, not a runtime surprise.
- Capabilities compose by union up the call graph and MUST be a subset of
  what the `app` node grants.
- Data-flow labels (`public`, `internal`, `secret`, `pii`) travel with
  fields. A `secret` or `pii` field MUST NOT reach a `ui` node or a
  `net.egress` port unless a `policy` node explicitly declassifies it.
- Generated code MUST enforce the same checks at runtime (defense in depth);
  static proof does not excuse a permissive runtime.

## 5. Budgets as types

A budget is a set of resource bounds declared on `app` and refinable per
node:

```aks
budget { ram: 128mb, cpu: 50ms/req, latency p95: 200ms, token: $0.01/req }
```

Dimensions in v0.1: `ram` (resident), `cpu` (per request or per tick),
`latency` (percentile), `token` (agent cost per operation), `energy`
(reserved for edge). Composition rules:

- Resident resources (`ram`) compose by **sum** over concurrently live nodes.
- Per-request resources (`cpu`, `token`) compose by **sum along a call path**
  and MUST be checked against the tightest enclosing bound.
- Latency composes by **max-plus** along a path (sum of sequential hops,
  max of parallel branches).
- A node that cannot state its cost MUST declare `budget: unknown`, which
  the checker reports as a warning and `aksir budget` surfaces explicitly.
  Silent unknowns are forbidden; declared unknowns are honest.

The checker MUST reject a graph whose composed budget exceeds the `app`
bound, with a diagnostic naming the path that busts it. Runtime enforcement
(scheduler quotas, request deadlines) is a later phase; v0.1 proves the
static check.

## 6. Delta patches

Agents do not rewrite graphs; they patch them. A patch is a JSON document:

```json
{
  "base": "sha256:<canonical graph hash>",
  "ops": [
    { "op": "replace", "node": "entity.Product",
      "expect": "sha256:<node hash>",
      "with": { "kind": "entity", "fields": ["..."] } },
    { "op": "add", "node": "api.searchProducts", "with": { "...": "..." } }
  ],
  "provenance": { "agent": "<model/tool>", "intent": "<why>", "tokens": 1234 }
}
```

- `base` and per-node `expect` hashes MUST match before any op applies;
  a stale patch fails atomically, never partially.
- After applying, the full checker MUST pass before the new graph is
  accepted. A patch that breaks a budget or capability is rejected whole.
- Provenance is mandatory: which agent, what intent, how many tokens.
  This feeds the token benchmark and later audit.
- Applying a patch appends one line to an append-only sidecar log next
  to the resulting .aks file, `<name>.aks.provenance.jsonl`:

  ```json
  {"timestamp": "2026-12-28T00:00:00Z", "base": "sha256:<before>",
   "result": "sha256:<after>",
   "ops": [{"op": "add", "node": "api.searchProducts"}],
   "provenance": {"agent": "...", "intent": "...", "tokens": 1234}}
  ```

  Failed or stale patches record nothing. When `patch --out` writes a
  new file, prior log entries are carried over so history follows the
  graph. The log is audit data only; it never affects checking.

### 6.1 Explain

`aksir explain <file.aks> [node-id] [--json]` answers why a node exists.
Without a node id it summarizes the graph: hash, node counts by kind,
budget report, provenance entry count and last patch. With a node id it
shows kind, canonical line, content hash, capabilities, budget, edges
in/out, and the provenance history that added/replaced/removed that
node. Unknown node ids exit 1 with similar-id suggestions. A missing
provenance log is not an error: history is empty and noted as such.
Output ordering is deterministic; `--json` keys are stable.

## 7. Diagnostics

`aksir check --json` emits machine-readable diagnostics; agents are the
primary reader. Each diagnostic MUST carry a stable code, the node ID, the
violated rule, and a suggested repair when one is mechanical.

```json
{ "code": "AKS-BUDGET-001", "node": "api.listProducts",
  "rule": "cpu path 80ms/req exceeds app bound 50ms/req",
  "path": ["ui.productsPage", "api.listProducts", "entity.Product"],
  "repair": "raise app cpu bound or add pagination to listProducts" }
```

## 8. Code generation

v0.1 targets exactly two projections from one graph:

- **Backend:** TypeScript HTTP API + SQLite schema/migrations, validation
  generated from field types, capability checks generated from declarations.
- **Frontend:** TypeScript UI (list + form per entity in the test app),
  typed client generated from `api` nodes.

Generated code is a build artifact. Humans and agents MUST NOT edit it;
fixes go through the graph. Every generated file carries the graph hash it
was built from.

## 9. Non-goals for v0.1

No realtime kernel, no ROS 2 replacement, no bundled LLM, no AGI claims, no
production robotics safety claims, no general-purpose escape hatch that
bypasses capability or budget checks. Interop `port` nodes are specified
here but implemented in Phase 3.

## 10. Open questions (RFC)

1. Budget algebra for GPU/VRAM and streaming workloads.
2. Patch conflict resolution when two agents patch sibling nodes.
3. How much of the checker must be proved vs. property-tested.
4. Edge profile: `no_std` runtime size ceiling and energy accounting.

## Interop ports (Phase 3, implemented 27 December 2026)

```aks
port chargePayment POST https://payments.example.com/charge <- Receipt -> Receipt cap { net.egress } budget { cpu: 20ms/req }
api checkout POST /checkout <- Receipt -> Receipt uses chargePayment auth { admin } cap { db.write, net.egress } budget { cpu: 15ms/req }
```

Checker rules: a port requires `net.egress` on itself and on any api that
`uses` it (AKS-CAP-001); secret/pii fields of the port input entity are
rejected as egress (AKS-FLOW-002) - send a projection entity instead;
composed cpu budget along api -> port is checked against the app bound
(AKS-BUDGET-001 with path). Every build target emits `openapi.json`,
`mcp-tools.json`, and a typed `client.ts` beside the generated system,
secret/pii fields excluded from all three by default. Example:
`examples/shop-payments.aks`.

Non-GET ports require an Idempotency-Key header. See
[operation handling](operations.md) for reservations, conflicts and recovery.
A GET API cannot use a mutating port (AKS-PORT-001).

When an API
`uses` a port, the generated handler calls the port during request
handling, after validation and before the database insert, so a port
failure leaves the reservation in place without creating the business row. The request body sent to the port is
the created object projected to public fields only - secret/pii never
egress. Response shape: non-GET apis return
`{ ...created, port: <port response> }` (201); GET apis return
`{ data: [...rows], total, limit, offset, port: <port response> }`
for lists (200), `{ ...row, port }` for single/update. A non-JSON port
response is embedded as a string. Port failure, non-2xx, or timeout
returns `502 {"error":"port <name> failed"}` - no crash, no secret
leak. Timeout is the port's `latency`/`latency_p95` budget in ms when
declared, else 5000 ms. The port URL can be overridden per deployment
with env `AKSIR_PORT_<PORT_NAME_SNAKE_UPPER>_URL`
(e.g. `AKSIR_PORT_CHARGE_PAYMENT_URL`), which is also how tests point
the handler at a local mock.

TypeScript uses fetch for HTTP(S). Native Rust invokes the system curl
executable with certificate verification, a timeout and a 1 MiB response
limit. Both targets reject redirects. A WASM build that needs a port
stops before writing files with AKS-TARGET-001 naming the API.

## Sensitive writes

The same authenticated POST, PUT and PATCH endpoints accept optional
`secret` and `pii` fields in the root object only if `admin` is explicitly
listed in the route and the authenticated role is admin. A role allowed
to write ordinary fields receives 403 if it supplies any private field,
including null. An `auth { any }` route does not opt in. The normal role
policy controls deletion. Nested input cannot set private fields.

Explicit null clears a column. Omitting it on PUT or PATCH preserves the
stored value. Private writes are stored in SQLite. Labels do not encrypt
columns. Responses, UI, hooks and default client contracts omit these fields.
Treat the graph and generated server source as private too.

Run `aksir build app.aks --out dist --admin-contracts private-contracts`
to generate a separate OpenAPI, MCP and TypeScript client for trusted
admin callers. Private request properties are writeOnly, nullable and
marked x-aksir-write-role=admin. Keep the directories disjoint and never
serve the privileged files to browsers. The option only emits contracts.
Server role checks apply on every build.

## Edge / robotics profile (Phase 4, implemented 27 December 2026)

```aks
sensor lidar range_m float cap { device.read } budget { cpu: 2ms/req }
actuator motor speed float cap { device.actuate } limit { speed: -1..1 }
control-loop drive 20hz reads lidar writes motor safety { stop_distance_m: 0.5, max_speed: 0.8 } budget { cpu: 5ms/req }
```

Checker rules: sensors require `device.read`, actuators require
`device.actuate` and a `limit` envelope for their signal (AKS-SAFE-001,
unbounded actuation is rejected); a control loop writing an actuator
requires a `safety` envelope with `stop_distance_m` and `max_speed`
(AKS-SAFE-002), `max_speed` must fit inside the actuator limit
(AKS-SAFE-003), and loop+sensor cpu must fit the loop period
(AKS-BUDGET-002). `aksir simulate` runs a deterministic digital twin:
an obstacle approaches, the loop commands `max_speed` outside the
envelope and must command 0 inside it; violations are reported, and
simulation is refused while checker diagnostics exist. Example:
`examples/robot.aks`. This is envelope simulation, not a safety
certification; production robotics claims still require external audit,
hardware-in-the-loop testing, and a ROS 2 adapter (not yet built).

## Strictness and generated-server hardening (v0.2.0 audit)

`.aks` source is LLM-written, so the parser is a security boundary:
anything not understood is an error with a line number, never silently
ignored. Unknown node kinds, blocks, budget keys/units, capabilities
(whitelist: `db.read`, `db.write`, `api.read`, `api.write`,
`net.egress`, `fs.read`, `fs.write`, `device.read`, `device.actuate`),
field types, and data labels are rejected. Budget values are normalized
at parse time (`cpu: 2s/req` is 2000ms/req and busts a 50ms bound;
`cpu: fast` is malformed). Api methods are GET, POST, PUT, PATCH, DELETE (see CRUD section);
anything else, and PUT/PATCH/DELETE without a `{id}` segment, is
rejected, never generated as an insert.
Api paths accept literal segments of `[A-Za-z0-9._~!$&()*+,=:@%-]`
plus whole-segment `{id}` parameters; ui paths are literal only.
Quotes,
backticks, `${...}`, semicolons, dot segments, and whitespace are
rejected, and codegen additionally escapes every interpolated literal.

Generated servers (all targets): request bodies are capped at
1,000,000 bytes (413), must be a JSON object with known fields only,
and are strictly type-validated with no coercion (null body, object for
a bool field, string for a number -> 422); handlers run under
try/catch / catch_unwind / host trap handling (500 JSON, server stays
up). Schema migration is additive at startup: missing tables are
created and missing columns added nullable, so adding a field does not
crash a server reading an older database. Rename/destructive
migrations are not implemented. Every ui node generates a page, served
at its declared path unless an api route owns that path (then
`/<uiName>.html`); the page routed to /, otherwise the first by node name, is also the index.
Generated UI renders data with `textContent`, never `innerHTML`.

## Authentication and authorization (implemented 28 December 2026)

An api node may declare who may call it, in one block:

```aks
api createProduct POST /products <- Product -> Product auth { admin, editor } cap { db.write }
api listProducts GET /products -> [Product] auth { any } cap { db.read }
```

Rules: `auth` is api-only (any other node kind is a parse error, and
AKS-AUTH-001 in the checker for programmatic graphs). Roles match
`[a-z][a-z0-9_-]*`, are unique, and `auth { any }` - any authenticated
caller - must stand alone. GET defaults to public. POST, PUT, PATCH and
DELETE require exactly one access declaration. Use an auth block or the
standalone keyword `public` after the optional uses clause and before cap.
Missing write access or conflicting declarations produce AKS-AUTH-003.
POST, PUT, PATCH and DELETE on an entity containing secret or pii columns
require auth (AKS-AUTH-004). This includes DELETE even though it has no input body.
The role `auth { public }` still requires a bearer credential.
Auth is orthogonal to capabilities: `cap` says what the node may do,
`auth` says who may call it. No new capability is required.

Runtime: callers send `Authorization: Bearer <token>`. A role's token
comes from the deployment environment, never the graph:
`AKSIR_TOKEN_<ROLE>` with the role uppercased and `-` turned into `_`
(`shop-manager` -> `AKSIR_TOKEN_SHOP_MANAGER`; `any` also accepts
`AKSIR_TOKEN_ANY` and every other declared role's token). Comparison
is constant-time (SHA-256 digests + `timingSafeEqual` in generated JS,
manual constant-time compare in generated Rust). Outcomes: missing or
invalid token `401`, a token valid for a different role `403`, and -
fail closed - if an auth-declared endpoint's role tokens are not all
configured in env (empty counts as missing) it answers
`503 {"error":"auth not configured"}` to everyone rather than silently
going public. For `auth { any }`, at least one known role token must
be configured.

Per target: TypeScript and native Rust enforce in the generated
server. The WASM module receives no headers, so the generated
`host.mjs` enforces the same check before calling the module; anyone
embedding the module directly must enforce it themselves. Generated
UI pages use a masked input held on the current page. Protected
requests read its value, public requests omit the token, and clearing
the input or leaving the page discards it. OpenAPI output gains a
`bearerAuth` security scheme plus per-operation `security`,
`x-aksir-auth` roles, and 401/403/503 responses; MCP tools carry
`x-aksir-auth`; `client.ts` functions accept `{ token }` (falling back
to `AKSIR_TOKEN` env) and never send it to external ports. Example:
`examples/shop-auth.aks`.

Shared role tokens have no per-user attribution. For the optional
TypeScript roster and per-user databases, see [private mode](private-mode.md).
Terminate TLS before sending bearer credentials over a network.

## MCP server (implemented 28 December 2026)

`aksir mcp` is a stdio MCP server: JSON-RPC 2.0, newline-delimited,
zero dependencies, nothing but protocol on stdout. It implements
`initialize` (echoes the client's `protocolVersion`, default
2024-11-05), `notifications/initialized` and other notifications
(never answered), `ping`, `tools/list`, and `tools/call`, including
JSON-RPC batches. Unknown methods return -32601, unknown tools and
bad params -32602, malformed JSON -32700; the server survives all of
them. Tool-level failures (diagnostics, rejected patch, missing file,
refused build) are `isError` tool results with structured payloads,
not protocol errors, so the agent can read and repair them.

Tools, all wrapping the same code as the CLI:

- `aksir_llms {}` - returns llms.txt, so an agent that has never seen
  Aksir learns the syntax in-band (also shipped as package data).
- `aksir_check {source|path}` - ok, graph hash, node count, all
  diagnostics with line numbers and hints in one pass.
- `aksir_budget {source|path}` - budget report plus diagnostics.
- `aksir_patch {path, patch, out?, dry_run?}` - delta patch with
  mandatory provenance; rejected whole on stale base or checker
  failure; writes back to `path` (or `out`) and appends to the
  provenance log. `dry_run` validates and writes nothing.
- `aksir_explain {path, node?}` - graph summary, or one node with
  hash (the `expect` value patches need), edges, auth, provenance.
- `aksir_build {path, out?, target?}` - ts/rust/wasm build, refused
  while diagnostics exist; returns the written file list.

Every result carries `content` (text) plus `structuredContent`.
Input schemas are declared in `tools/list` with
`additionalProperties: false`; unknown arguments are errors, in the
same strict spirit as the parser. Path safety: tools only operate on
paths the caller passes, and no shell is ever invoked. Limits: stdio
transport only (no HTTP/SSE), tools only (no resources/prompts/
sampling), one server process per client.

## CRUD basics (implemented 28 December 2026)

```aks
api listProducts GET /products -> [Product] cap { db.read }
api createProduct POST /products <- Product -> Product auth { admin } cap { db.write }
api getProduct GET /products/{id} -> Product cap { db.read }
api updateProduct PUT /products/{id} <- Product -> Product auth { admin } cap { db.write }
api patchProduct PATCH /products/{id} <- Product -> Product auth { admin } cap { db.write }
api deleteProduct DELETE /products/{id} -> Product auth { admin } cap { db.write }
```

Example: `examples/shop-crud.aks` for SQLite. Use `examples/shop-wasm.aks`
for the memory-only target. CRUD semantics are shared by the
TypeScript, Rust, and WASM targets for supported graphs:

- `{id}` is the only path parameter (whole segment, URL-decoded;
  other `{name}` params are parse errors). Literal routes win over
  `{id}` routes (`/products/search` is not an id). When the entity
  `id` field is `uuid`, a malformed id is `422`, a missing row `404`.
- PUT is a full update (same required-field validation as create;
  omitted optional public fields become null). PATCH updates only
  provided fields. Unknown fields and empty patches return `422`.
  SQLite PUT and PATCH omit absent secret and pii fields from SET.
  An explicit null clears a sensitive column. Neither label is returned.
  WASM rejects graphs containing these fields. DELETE
  answers `200 {"deleted": true}` (chosen over 204 so generated
  clients always parse JSON); deleting a missing row is `404`.
  Auth applies exactly as on POST.
- List endpoints paginate: `?limit=&offset=`, defaults limit 50,
  offset 0; limit is clamped to 500; non-numeric, negative, or
  limit < 1 is `422`. Response envelope is
  `{data, total, limit, offset}` on every target (a breaking change
  from the bare array of v0.2.0; the generated UI and client use the
  envelope). Port-using lists add a `port` key.
- Checker: PUT/PATCH/DELETE require `{id}` and `db.write`, GET
  single requires `db.read` and `-> Entity`, GET list `-> [Entity]`,
  PUT/PATCH `<- Entity -> Entity` (same entity), DELETE no input
  (AKS-METHOD-002, AKS-CAP-001). OpenAPI carries path/query
  parameters and the envelope schema; MCP tool schemas carry
  `id`/`limit`/`offset`; `client.ts` gets `id` arguments,
  `Page<T>` list returns, and limit/offset options.
- SQLite references such as `customerId: Customer` use the parent UUID.
  The optional form `customerId: Customer?` also accepts null. The parent
  ID must be visible and non-nullable. The checker rejects a sensitive
  reference or an invalid parent ID with AKS-REL-001. SQLite enforces
  foreign keys and indexes child columns. Missing parents and restricted
  deletes return 409. Eligible list and single GET routes support
  `?include=parents` through a SQL LEFT JOIN. Plain POST accepts parent
  objects up to four levels deep and 100 total rows including the root. See
  [relationship rules](operations.md) for permissions and exclusions.
- WASM rejects secret, pii and reference fields with AKS-TARGET-002 before
  writing any output. Use examples/shop-wasm.aks for a compatible graph.

## Custom-logic escape hatch (implemented 28 December 2026)

```aks
api createProduct POST /products <- Product -> Product uses applyDiscount auth { admin } cap { db.write } budget { cpu: 15ms/req }
fn applyDiscount ./handlers.ts#applyDiscount <- ProductPublic -> ProductPublic cap { db.write } budget { cpu: 20ms/req, latency: 100ms }
```

Example: `examples/shop-discount.aks` + `examples/handlers.ts`.
`uses` names a port **or** an fn (both existing is ambiguous,
AKS-REF-001). Semantics:

- **Target:** TypeScript only. Rust/WASM builds refuse graphs with fn
  nodes with a clear diagnostic (AKS-FN-003 via CLI), never silently
  ignore them. The generated `server.ts` imports
  `{ export as __aksir_fn_<name> }` from the declared module; the
  module path is relative to the generated `server.ts` (the build
  out dir) and the build copies nothing — the user places the
  hand-written file at that relative path (or declares e.g.
  `../handlers.ts#applyDiscount`). Only fns used by an api are
  imported. Parser accepts only `./` or up to three `../` segments,
  ordinary path segments, `.ts/.mts/.js/.mjs`, and a plain
  identifier export: no absolute paths, quotes, backticks, `${}`,
  or semicolons (the path is interpolated into an import, and .aks
  is LLM-written).
- **Boundary:** custom code is untrusted, like a port. It receives
  only the public projection of the subject (secret/pii fields never
  cross), plus `ctx { method, path, params, auth: { roles, caller } }` —
  roles are the api's declared allowed roles, not caller identity
  (caller is null in shared mode and contains id and role in private mode); the bearer token itself is
  never passed. Declared fn input/output entities may not carry
  secret/pii fields (AKS-FLOW-003): declare a projection entity.
- **Type rule:** the subject is the entity the handler operates on
  (api output, else input). Declared fn input/output entities must
  be projections of it — every field a public field of the subject
  with the same type (AKS-FN-002). When fn input is declared, only
  those fields are passed. A list api passes rows, so fn types
  there must be exactly the api output `[Entity]`. Undeclared fn
  input receives the full public projection; undeclared output
  means a side-effect hook whose return value is ignored.
- **Transform semantics:** with a declared output, the return value
  is validated strictly (object, projection keys only, exact types,
  required non-optional fields; `id` optional and server-owned) and
  merged over the subject **before** the write: POST/PUT write the
  merged public fields (secret/pii still come from the validated
  body), PATCH merges returned keys into the patch, GET single/list
  answer the merged subject/rows, DELETE answers
  `{deleted: true, fn: <output>}`. Throw, timeout, or invalid
  output answers `502` with no partial write and no crash. Timeout
  is the fn latency budget (else 5000ms); it bounds how long the
  handler waits, it does not cancel the fn.
- **Caps/budgets:** fn caps must be a subset of the using api's caps
  (AKS-CAP-001) and of app grants (AKS-CAP-002); cpu composes
  api->fn against the app bound like api->port (AKS-BUDGET-001,
  path named). The escape hatch does not bypass capability or
  budget checks (section 9 non-goal stands). Caps are declarations
  the checker enforces statically; they do not sandbox the fn at
  runtime — hand-written code runs with the server's privileges.
- **Interop:** OpenAPI carries `x-aksir-uses-fn` + `x-aksir-fn`
  metadata and a 502 response; MCP tool definitions carry the same
  metadata (fn nodes appear as tools too); `aksir explain` shows fn
  edges; delta-patch serialization round-trips fn nodes.


## Full-stack development revision

These implementation rules supersede earlier draft examples.

- POST and PUT take the same entity as their output. CRUD storage needs
  an id of type uuid visible in the public projection. The public write
  schema omits id, secret and pii. PATCH requires at least one writable
  field. MCP tools with a path id and a body take separate id and body keys.
- A list uses the only matching GET, or the unique one sharing the UI or
  create path. Use "list Product via listProducts" to select it explicitly.
  A form references a matching POST. Only forms with api.write can expose
  sibling edit/delete operations. List fields are independent of form inputs.
- List query q is an ASCII case-insensitive literal substring, up to 100
  characters, against public string columns. Filters precede counting and
  pagination. SQLite uses rowid order, in-memory WASM uses insertion order.
- SQLite startup runs the schema changes in one transaction. New id columns
  on newly created tables are non-null primary keys. Existing tables need
  nonempty unique IDs before an index can be added. Backup and backfill
  old records before introducing newly required fields.
- CPU and token checks sum known values on UI to API to fn/port paths.
  Unknown CPU contributions appear as null in budget JSON. Runtime scheduling,
  peak memory analysis and full latency composition remain outside this check.
- Simulation runs every loop independently. Sensor, loop and actuator CPU
  count toward the tick period. An injected missing sample or an out-of-range
  reading latches a zero command through the last step. The model assumes
  instantaneous response and independent loops with no actuator arbitration.
