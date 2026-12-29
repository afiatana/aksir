# Changelog

## [0.5.1] - 2026-12-29

- Generated TypeScript servers compile each parameterized path once at startup.
- The npm package now declares Node 24 or newer for generated SQLite servers.
- Both parsers reject reserved storage names and case-insensitive field collisions.
- Generated TypeScript servers stop reading port responses above 1 MiB.
- SQLite connections now request WAL and wait up to five seconds for a busy writer.
- Nested creates are limited to 100 rows in a single transaction.

- The Python, npm and Rust CLIs report the packaged version with --version.
  The Rust crate is a checker subset. Use Python or npm for code generation.

- TypeScript idempotency now uses the authenticated role or private caller
  ID and role. Reconcile 0.5.0 reservations that return 409 after upgrading.

- Sensitive root POST/PUT/PATCH values now require a caller authenticated
  as admin on an API naming that role explicitly. Other roles can still edit
  public fields. Generate trusted write schemas with --admin-contracts DIR.

- Both checkers reject public DELETE on entities with secret or pii columns
  (AKS-AUTH-004). Add an auth block to the DELETE route before rebuilding.

## [0.5.0] - 2026-12-29

- Generate joined parent reads and atomic nested creates for compatible
  SQLite CRUD routes. These operations respect each parent API's access
  requirements and exclude sensitive parent data.
- Rust HTTP and HTTPS ports now require the system curl executable on PATH.
  Certificate verification is mandatory. Both targets reject redirects.
- Add an opt-in Midtrans Sandbox exercise for checkout, replay and status lookup.


- Require Idempotency-Key on calls to non-GET ports. Update clients and
  review [retry and reconciliation rules](docs/operations.md) before deployment.
- Enforce indexed UUID references for SQLite on TypeScript and native Rust.
  Back up and migrate existing columns before adding reference constraints.
- WASM builds now reject sensitive fields and references before file output.
  Switch existing shop deployments to TS/Rust or use examples/shop-wasm.aks.
- Guard and Quantum are optional standalone plugins. Install from the
  plugins directory and replace `aksir guard` and `aksir quantum` with
  `aksir-guard` and `aksir-quantum` respectively.

## [0.4.1] - 2026-12-29

### Security and upgrade notes

- Generated SQLite PUT handlers preserve omitted secret and pii columns.
  PATCH also updates only supplied columns. Explicit null still clears a
  sensitive value. Back up data before upgrading. Previously cleared values
  require recovery from a trusted backup.
- POST, PUT and PATCH accepting secret or pii fields require authentication.
  Missing authentication gives AKS-AUTH-004 even for explicit public writes.
- **Breaking validation change** for existing graphs. POST, PUT, PATCH and
  DELETE must declare access. Use `auth { admin }` and configure the role's
  bearer token. An intentionally anonymous endpoint can use `public`, e.g.
  `api submit POST /votes <- Vote -> Vote public cap { db.write }` for an
  entity without sensitive fields. GET retains its previous default.
  Review each endpoint individually. Missing or conflicting access declarations
  give AKS-AUTH-003. Update patch base hashes after editing a graph.

Run `aksir check` and regenerate and redeploy the application. Upgrading
the CLI alone leaves previously generated servers unchanged.

## [0.4.0] - 2026-12-28

Aksir remains in alpha. Review generated applications before deployment.

### Added

- Preview patches with CLI --dry-run or MCP dry_run. Inspect affected nodes,
  endpoints, declared budgets and schema or permission changes before writing.
- Generate responsive CRUD forms with search, pagination and error feedback.
- Run a control-loop simulation with a missing sensor sample. Simulate small
  circuits locally and export OpenQASM 3. Both tools are software models.
- Use the optional private TypeScript mode with separate per-user SQLite files.
  Check build manifests with Guard and optionally scan using Defender or ClamAV.

### Changed

- Regenerate clients and MCP integrations. Send path IDs separately from
  write bodies. Omit id, secret and pii fields from the body. PATCH needs
  at least one writable field.
- Deploy index.html alongside the TypeScript server or WASM host. UI forms
  require a matching POST. Bind ambiguous lists explicitly with via.
- Back up existing SQLite databases and resolve missing or duplicate IDs
  before upgrading. CRUD storage requires a public UUID id.
- WASM builds that depend on external ports now fail at build time.
  Switch those graphs to TypeScript. CPU and token checks now include
  the full declared call path and may reject previously accepted graphs.

### Fixed

- Deliver HTTP 413 for oversized uploads without immediately resetting the socket.

- Keep form input on failed writes and resolve list routes deterministically.
- Coordinate in-place patch writers and recheck graph hashes before replacement.
- Detect usable Python interpreters on Windows and isolate the bundled npm
  compiler from Python modules in the calling project.
