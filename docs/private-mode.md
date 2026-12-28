# Private TypeScript applications

Use this option for a small, static roster whose members should see their
own records. Each user gets a separate SQLite file. Shared team records,
row sharing, registration, OAuth and session management are outside this
mode. Protect the data directory and roster with OS permissions. Use HTTPS
for network access. The server otherwise listens on its configured port.

1. Build with `python -m aksir build examples/shop-private.aks --out dist`.
   Every API must declare auth. The UI shell is still publicly served.
2. Generate an independent random bearer credential for each user, for
   example with Python's secrets.token_urlsafe(32). Give the credential
   to that user privately. Do not use passwords or commit the credentials.
3. Store a JSON array outside dist and source control. Each entry has an
   **id** of 1 to 64 ASCII letters, digits, underscores or hyphens, a
   **role** such as admin or reader, **expires** as Unix seconds and
   **tokenSha256** as the 64 lowercase hex digits of the SHA-256 digest
   of the UTF-8 token. The roster accepts 1 to 64 distinct users.
4. Set AKSIR_USERS_FILE to its absolute path and AKSIR_DB to a private
   file prefix. Start with `node dist/server.ts`. Enter the original
   bearer token into the page. Readers can list and view. Admins can write.
   Use AKSIR_AUDIT=1 for one JSON line per finished request with a time,
   method, status and authenticated user ID, if available.

Private mode disables shared role credentials. It reads the roster on
startup and checks expiry on each protected request. To revoke or rotate a
token, edit the roster and restart all instances. Never recycle IDs. Each
ID is mapped to a stable database suffix. Back up all files before updates.
Existing shared data is not automatically distributed. The memory-only
database option loses data when the process exits.

The isolation guarantee covers generated SQLite handlers. Custom functions
run with the server process's privileges, and external services have their
own access policy. Review them separately. Without the environment variable,
the default is a shared database with per-role tokens. Rust and WASM hosts
refuse to start with AKSIR_USERS_FILE defined.
