#!/usr/bin/env node
// Sync the Python sources bundled in the npm package from aksir/.
//
// packages/npm/python/aksir is a generated copy, never edited by hand:
// `npm pack`/`npm publish` run this via the prepack hook, and CI runs
// it and fails if the committed copy drifted from aksir/.
import { cpSync, rmSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const src = join(root, "aksir");
const dst = join(root, "packages", "npm", "python", "aksir");

rmSync(dst, { recursive: true, force: true });
cpSync(src, dst, {
  recursive: true,
  filter: (p) => !p.includes("__pycache__") && !p.endsWith(".pyc"),
});
const files = readdirSync(dst).filter((f) => f.endsWith(".py")).sort();
console.log(`synced ${files.length} python modules -> packages/npm/python/aksir`);
