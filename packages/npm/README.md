# Aksir

**AI writes one graph. Aksir builds the whole system, on budget.**

Aksir (*aksara* + IR) is an AI-native intermediate language: agents patch one
semantic graph, the compiler enforces capability, safety, and resource
budgets, and codegen emits backend, frontend, and edge/robotics targets that
run light on CPU, GPU, and low-memory devices.

> Status: alpha (0.4.1), design phase. Nothing here is production-ready yet.

For 0.4.1, declare access on every write API. See the
[upgrade notes](https://github.com/afiatana/aksir/blob/main/CHANGELOG.md).

## Install

```sh
npm install -g @layardigital/aksir
```

Requires Node >= 18 and Python >= 3.10 on PATH. The reference compiler is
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
aksir guard dist --json             # inventory only, no malware scan
aksir quantum bell.json --json      # local circuit simulation
aksir simulate robot.aks --json     # robotics safety-envelope simulation
```

See [examples](https://github.com/afiatana/aksir/tree/main/examples)
and [Guard scan options](https://github.com/afiatana/aksir/blob/main/docs/guard.md).

Checker exit codes: `0` ok, `1` checker diagnostics, `2` parse/usage error.

## Links

- Homepage: https://aksir.layardigital.agency
- Repository: https://github.com/afiatana/aksir
- License: Apache-2.0
