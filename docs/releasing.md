# Releasing Aksir

Status: alpha. Version 0.1.0 is the first public release on each registry;
its job is to claim the `aksir` name with a real, working package — not to
promise stability. Nothing here is production-ready.

Names verified free on PyPI, npm, and crates.io on 2026-12-27. Recheck
immediately before publishing; a name taken in the meantime changes the plan.

## Order

Publish PyPI first (reference compiler), then npm (shim over the same Python
sources), then crates.io (Rust front-end subset). Verify each registry page
and a clean install before moving to the next. Tag `v0.1.0` on GitHub last,
once all three are live.

Before any publish: bump the version in all three places if it ever changes
(`pyproject.toml`, `packages/npm/package.json`, `packages/crate/Cargo.toml`)
and rerun the test suite (`python3 -m unittest discover -s tests`,
`cargo test` in `packages/crate`). The Python sources bundled in the npm
package are a generated copy: `scripts/sync-npm.mjs` refreshes
`packages/npm/python/aksir` from `aksir/`, runs automatically via the npm
`prepack` hook, and CI fails if the committed copy drifted. Never edit the
copy by hand.

## 1. PyPI

Build and check:

```sh
python3 -m build --outdir ../dist .
twine check ../dist/aksir-0.1.0*
```

Publish (needs a PyPI account with 2FA; create an API token scoped to the
project after the first upload — the very first upload needs an
account-scoped token because the project does not exist yet):

```sh
twine upload ../dist/aksir-0.1.0.tar.gz ../dist/aksir-0.1.0-py3-none-any.whl
```

Verify: https://pypi.org/project/aksir/ and, in a clean venv,
`pip install aksir && aksir check examples/shop.aks --json` → `"ok": true`.

## 2. npm

```sh
cd packages/npm
npm pack --dry-run          # inspect the file list
npm publish --access public # needs npm login + 2FA; granular token with
                            # publish rights for the aksir package also works
```

The package has zero npm dependencies; it bundles the Python sources and
requires Node >= 18 plus Python >= 3.10 on the user's PATH.

Verify: https://www.npmjs.com/package/@layardigital/aksir and
`npm install -g @layardigital/aksir && aksir check examples/shop.aks --json` → `"ok": true`.

## 3. crates.io

```sh
cd packages/crate
cargo publish --dry-run
cargo publish   # needs `cargo login` with a crates.io API token
                # (scope: publish-new for the first release,
                #  publish-update afterwards); email must be verified
```

Verify: https://crates.io/crates/aksir and
`cargo install aksir && aksir check examples/shop.aks --json` → `"ok": true`.
Docs build automatically at https://docs.rs/aksir.

## Honest-status checklist

- README on every registry says alpha / design phase.
- No production, robotics-safety, or AGI claims anywhere in package metadata.
- The crate documents that its graph hash is not yet byte-identical to the
  Python reference hash.
- The npm README states the Python >= 3.10 requirement up front.
