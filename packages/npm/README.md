# Aksir

**Describe your data once. Generate CRUD APIs and forms from one graph.**

Generate APIs, forms and client contracts for CRUD applications.
This package runs the Python reference compiler through Node.js.

> Status: alpha (0.5.1), design phase. Nothing here is production-ready yet.

Declare access on every write API. Non-GET ports require Idempotency-Key.
Native Rust HTTP(S) ports need curl on PATH. See the
[upgrade notes](https://github.com/afiatana/aksir/blob/main/CHANGELOG.md).

## Install

```sh
npm install -g @layardigital/aksir
```

Requires Node >= 24 and Python >= 3.10 on PATH. The reference compiler is
zero-dependency Python; this package bundles its sources and runs them via
your system Python. The launcher checks Python 3.10+ and isolates imports
from the calling project. Generated TypeScript servers require Node 24+.

## Use

```sh
aksir check app.aks --json          # machine-readable diagnostics for agents
aksir budget app.aks                # resource budget report
aksir build app.aks --out dist      # emit TypeScript backend + frontend
aksir build app.aks --target rust   # native zero-crate Rust target
aksir build app.aks --target wasm   # WebAssembly target
aksir patch app.aks delta.json --out app2.aks
aksir simulate robot.aks --json     # robotics safety-envelope simulation
```

See [examples](https://github.com/afiatana/aksir/tree/main/examples)
and [port retry rules](https://github.com/afiatana/aksir/blob/main/docs/operations.md).
Use TypeScript or native Rust for SQLite relations and sensitive fields.
Eligible CRUD endpoints support joined reads with `?include=parents`
and transactional nested creates. WASM rejects sensitive fields and relations.

Checker exit codes: `0` ok, `1` checker diagnostics, `2` parse/usage error.

## Links

- Homepage: https://aksir.layardigital.agency
- Repository: https://github.com/afiatana/aksir
- License: Apache-2.0
