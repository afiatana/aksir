# SQLite relationships and external operations

## Store related records

Build `examples/orders.aks` with the TypeScript or Rust target. Authenticate
writes with an admin credential. POST a name to /customers, send the returned
UUID as customerId with total to /orders, then pass the order UUID as orderId
with sku and quantity to /lines. The generated form expects a UUID.

Each reference points to one parent. Many children can share that UUID.
Use an optional entity type such as `customerId: Customer?` to allow null.
Order the writes parent first and delete children first. Foreign keys use
ON DELETE RESTRICT. A malformed UUID returns 422. SQLite returns a 409
conflict for a missing parent or a delete that would create orphans.
References remain within the caller's database in private mode.

Generated servers request WAL mode and a 5-second busy timeout for each
SQLite connection before migration. Use a local disk shared by processes
on the same host. Keep the database and its -wal and -shm files together.
Use the SQLite backup API for a live database. Avoid network filesystems.

Back up existing databases first. A plain column cannot acquire a foreign key
through ADD COLUMN. If the startup check fails, rebuild the child table in a
reviewed migration with the correct REFERENCES, nullability and delete rule.
Backfill required fields, verify PRAGMA foreign_key_check and restore indexes
before restarting. Automatic table rebuilds are outside this release.

## Read and create parents

In the orders example, send this JSON to `POST /lines` with an admin bearer
token. This creates a customer, an order and a line in one SQLite transaction.

~~~json
{"orderId":{"customerId":{"name":"Ana"},"total":17000},"sku":"tea","quantity":2}
~~~

The result contains the line UUID and orderId. To reuse an existing record,
pass its UUID instead of an object. An object always creates a new parent.
A failed insert or invalid field rolls back all rows in this request.
Use at most four parent levels and 100 rows including the root. Exceeding
either limit returns 422 and rolls back the entire transaction. PUT and PATCH take UUIDs for references.

Use `GET /orders?include=parents` to add a `$related.customerId` object to
each order, while retaining the original UUID. With an optional, absent
parent its value is null. List search, totals and pagination apply to the
child records. Single-record GET routes also support this parameter.
Only direct parents are expanded, using LEFT JOIN. Multiple eligible
references appear under their respective field names.

A relation needs a plain GET or POST endpoint of the corresponding kind
on the parent. The parent must be public or require the same set of roles.
Both routes must be free of port and fn hooks. Only eligible references are
expanded. Unknown or unavailable includes return 422. Sensitive parent
fields are excluded from joined results and rejected in nested input.
Call the parent's authenticated endpoint directly to set those fields.
See the generated OpenAPI, MCP schema and client.ts for each route's options.

## Make one logical request

The generated API requires an Idempotency-Key whenever its port uses POST,
PUT, PATCH or DELETE. GET endpoints may only invoke read-only ports.
Use a unique random UUID per logical operation. Save it with the order before
the first call and reuse it on retries across page reloads and process restarts.
Keys are case-sensitive and limited to 1–128 ASCII letters, digits, dots,
underscores, colons or hyphens. Missing or malformed keys return 422.

~~~ts
// Keep the key in the caller's durable order record.
await checkout({total: 42, status: "new"}, {
  token: adminToken,
  idempotencyKey: order.checkoutKey
})
~~~

The generated client passes the key in an HTTP header. MCP tool schemas
use an idempotencyKey argument alongside body and any path id. Direct port
clients forward the header but bypass the generated API's SQLite ledger.
Use the server API when relying on local duplicate prevention.

## Retry and reconciliation

The generated server validates the request and commits a unique reservation
in _aksir_port_keys before calling the port. The provider receives the same
key. Use persistent SQLite, share the same database across processes handling
one operation, and ensure the provider supports that header. Use globally
unique keys across tenants. Keep the ledger for the lifetime of the orders.

- Both backends reject port responses above 1 MiB with 502. TypeScript
  enforces the limit while reading the decoded stream, even without a length.
- TypeScript commits the successful business write and its cached response
  in one transaction. The same key, authenticated caller, route and payload
  replay the recorded status and response. Shared tokens identify the role,
  so all callers with the same role share an identity. Private mode uses
  the stable user ID and role. Public routes have one anonymous identity.
  Credential rotation preserves replay for reservations made since 0.5.1.
  Existing 0.5.0 keys remain reserved and can return 409 after upgrading.
  Reconcile those orders before making further requests. Never delete the
  ledger to force a retry. A mismatch, concurrent operation
  or unresolved outcome returns 409. Top-level JSON field order is ignored.
- Native Rust uses system [curl](https://curl.se/docs/manpage.html) for HTTP(S).
  Use a trusted PATH and a current curl with an up-to-date CA store. Set
  AKSIR_CA_BUNDLE to a trusted PEM bundle for a private CA. Certificate
  verification stays enabled. Missing curl, TLS errors, redirects and
  responses above 1 MiB fail with 502. Repeats return 409, including
  completed requests, because Rust does not cache provider responses.
- A timeout, disconnect or rejected upstream call can return 502. A local
  constraint or storage failure can occur after the external side effect.
  The reservation remains in place. There is no automatic retry or expiry.
  Look up the original key in the provider's records and compare the local
  order before deciding whether to repair local data or create a new operation.

Do not issue a new key merely because the response was lost. Server and
provider cannot commit atomically. Different keys, independent databases,
restoring a stale backup and providers that ignore the header can still
produce duplicate charges. Protect database access and avoid sensitive
provider responses because TypeScript persists the returned response.
See [SQLite foreign key support](https://www.sqlite.org/foreignkeys.html).

## Midtrans Sandbox

From a source checkout with Python 3.10+ and Node 24+, set
`MIDTRANS_SERVER_KEY` to a sandbox-only Server Key using a local secret
manager. Keep it out of the graph, logs, frontend and repository. Run
`python -m examples.midtrans_sandbox` once to start a fresh test order.
This example requests a BCA virtual account for IDR 10,000 on the
[Midtrans Sandbox bank transfer API](https://docs.midtrans.com/docs/coreapi-core-api-bank-transfer-integration).
It starts an isolated TypeScript checkout and a loopback adapter for the
fixed order, submits twice with one key, checks the cached response and
verifies the provider transaction ID with a read-only status request.
The adapter holds the Server Key and never returns the virtual account
number to the generated server.

A pending virtual account is unpaid. The example treats only an accepted
settlement matching the order, currency and amount as paid. Use
`python -m examples.midtrans_sandbox --status UUID` with the UUID printed
before submission to check the original order, including after a timeout.
Running the command again without --status creates a different order.
[Midtrans idempotency](https://docs.midtrans.com/reference/api-headers)
has a five-minute retention window and can return 202 while processing.
Keep the local key and merchant order ID for reconciliation beyond that
window. See the [status API](https://docs.midtrans.com/docs/get-status-api-requests).

This sandbox exercise uses temporary storage and a fixed test amount.
Production deployments must persist orders, derive amounts on the server,
verify notifications, reconcile provider status and manage secrets separately.
