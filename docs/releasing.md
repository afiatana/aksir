# Releasing Aksir

Release the same reviewed commit to PyPI (`aksir`), npm
(`@layardigital/aksir`) and crates.io (`aksir`, parser/checker subset).
The optional plugins are independent releases. The examples below use 0.5.1.
Replace that version consistently on the next release.

## Prepare

1. Confirm the target version is unused on each registry. Update
   `pyproject.toml`, `aksir/__init__.py`, `packages/npm/package.json` and
   `packages/crate/Cargo.toml`. Update the changelog, version badges,
   README files, migration instructions and the three llms.txt copies.
2. Run `node scripts/sync-npm.mjs` and stage the generated npm compiler.
   Run `git diff --cached --check`. Review staged files for private data.
3. Run the commands below from the root with Python 3.10+, Node 24+,
   Playwright Chromium, Rust, the wasm32-unknown-unknown target, system
   SQLite, curl and OpenSSL on Linux. Run Windows CI too. Account for skips.
   The release test compares the CLI versions and all three manifests.

~~~sh
python -m unittest discover -s tests -v
python -m unittest discover -s plugins/guard
python -m unittest discover -s plugins/quantum
node scripts/test-ui.mjs
node scripts/test-ui.mjs --put-only
cargo test --manifest-path packages/crate/Cargo.toml
~~~

When modifying payment paths, follow [the sandbox guide](operations.md#midtrans-sandbox).
Keep provider credentials outside the repository. Never run a live charge in CI.

## Verify the release candidate

Use a clean checkout of the candidate commit with build and twine installed.
Build into a fresh directory outside the checkout. Check the file lists,
install locally in isolated directories, compare the npm and Python compiler
sources and run a generated example. Each binary is named aksir, so invoke
its own path to avoid testing a different registry's installation.

~~~sh
mkdir ../artifacts
python -m build --outdir ../artifacts
python -m twine check --strict ../artifacts/*
(cd packages/npm && npm pack --pack-destination ../../../artifacts)
npm publish ../artifacts/layardigital-aksir-0.5.1.tgz --access public --dry-run
cargo package --list --manifest-path packages/crate/Cargo.toml
cargo publish --dry-run --manifest-path packages/crate/Cargo.toml
~~~

## Publish and verify

Push the tested commit to main. Require all GitHub CI jobs to pass and
check the remote SHA again before dispatch. Keep registry tokens in a
credential store or the publishing process environment. Do not pass them
in command arguments or put them in files under version control.

1. Dispatch `gh workflow run publish-pypi.yml --ref main` for PyPI trusted
   publishing. Compare the workflow head SHA with the candidate and wait
   for success. Install the public wheel in a fresh virtual environment.
2. Verify the npm identity with `npm whoami`. Publish the reviewed tarball
   with `npm publish ../artifacts/layardigital-aksir-0.5.1.tgz --access public`.
   Complete npm authentication as requested. Wait for both the version and
   its tarball to propagate. Compare dist.integrity with the reviewed archive.
3. Use a crate-scoped token with publish-update access through
   `CARGO_REGISTRY_TOKEN` or Cargo's credential provider. Follow the
   [Cargo publishing guide](https://doc.rust-lang.org/cargo/reference/publishing.html).
   Run `cargo publish --manifest-path packages/crate/Cargo.toml` from the
   reviewed commit. Wait for the registry index to include the version.

~~~sh
python -m venv ../verify-python
../verify-python/bin/python -m pip install --no-cache-dir aksir==0.5.1
npm install --prefix ../verify-npm --cache ../fresh-cache @layardigital/aksir@0.5.1
cargo install --root ../verify-rust --version '=0.5.1' aksir
for cli in ../verify-python/bin/aksir ../verify-npm/node_modules/.bin/aksir ../verify-rust/bin/aksir
do
  "$cli" --version
  "$cli" check examples/shop.aks --json
done
~~~

If a registry is delayed, check the published metadata and download again
before considering another upload. Never overwrite released versions.
Record per-registry results. After all three installations pass, tag the
verified commit `v0.5.1` and push that tag without force.
