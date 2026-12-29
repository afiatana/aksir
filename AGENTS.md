# Working on Aksir

Read llms.txt for .aks syntax, docs/graph-ir-spec.md for implementation limits
and CONTRIBUTING.md for RFC, evidence and AI disclosure conventions. Start from
the Python sources in aksir/. packages/crate is a separate checker subset.

- Check an example with python -m aksir check examples/shop-crud.aks --json.
- Inspect a node with python -m aksir explain examples/shop.aks api.listProducts --json.
- Preview a delta with python -m aksir patch examples/shop.aks examples/add-search.patch.json --dry-run --json.
- Use python -m unittest discover -s tests -v for the suite. Node 24, Rust,
  SQLite and wasm32-unknown-unknown enable integration tests on Linux.
- Use node scripts/test-ui.mjs with Playwright and Chromium for the browser.
- Run plugin tests from each plugins/<tool> directory with python -m unittest discover.
- Run cargo test from packages/crate for the Rust subset.
- After Python edits run node scripts/sync-npm.mjs. Keep the three llms.txt
  copies identical with LF endings and test any edited examples.
- Generate into a new folder. Review external ports and hand-written modules
  before executing builds. Keep tokens, databases and trusted manifests
  outside release artifacts. See plugins/guard/README.md.
