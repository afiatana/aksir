# Aksir (Rust crate)

**Describe your data once. Generate CRUD APIs and forms from one graph.**

This crate is the Rust front-end subset of Aksir, an AI-native intermediate
language: agents patch one semantic graph, the compiler enforces capability,
safety, and resource budgets, and codegen emits backend, frontend, and
edge/robotics targets.

> Status: alpha (0.5.1), design phase. Nothing here is production-ready yet.
> The reference compiler (full checker + TypeScript/Rust/WASM codegen) is the
> Python package: `pip install aksir` or `npm install -g @layardigital/aksir`.

## What this crate does

- Parses `.aks` sources: magic header `aksir 1`, one node per line
  (`app`, `entity`, `api`, `ui`, `port`, `sensor`, `actuator`,
  `control-loop`).
- Computes a canonical SHA-256 graph hash. Note: the Rust canonical form is
  line-based and is **not byte-identical** to the Python reference hash yet;
  treat hashes as implementation-scoped until the spec freezes canonical
  serialization.
- Requires an explicit policy for writes (AKS-AUTH-003). Sensitive
  writes and deletes need auth (AKS-AUTH-004).
- Checker subset: a `secret`/`pii` entity field bound into a `ui` node's
  `fields { ... }` is rejected (`AKS-FLOW-001`).
- Zero external crates; SHA-256 is implemented in-crate.

## CLI

```sh
cargo install aksir
aksir check app.aks          # human-readable
aksir check app.aks --json   # machine-readable diagnostics
```

Exit codes: `0` ok, `1` checker diagnostics, `2` parse/usage error.

## Links

- Homepage: https://aksir.layardigital.agency
- Repository: https://github.com/afiatana/aksir
- License: Apache-2.0
