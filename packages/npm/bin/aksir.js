#!/usr/bin/env node
"use strict";
// Aksir npm shim: the reference compiler is Python (zero dependencies).
// This package bundles the Python sources under ../python and runs them
// with the system python3 (>= 3.10). No npm dependencies.
const { spawnSync } = require("node:child_process");
const path = require("node:path");

const pythonDir = path.join(__dirname, "..", "python");
const env = Object.assign({}, process.env, {
  PYTHONPATH: process.env.PYTHONPATH
    ? pythonDir + path.delimiter + process.env.PYTHONPATH
    : pythonDir,
});

for (const candidate of ["python3", "python"]) {
  const result = spawnSync(candidate, ["-m", "aksir", ...process.argv.slice(2)], {
    stdio: "inherit",
    env,
  });
  if (result.error && result.error.code === "ENOENT") continue;
  if (result.error) {
    console.error(`aksir: failed to run ${candidate}: ${result.error.message}`);
    process.exit(2);
  }
  process.exit(result.status === null ? 2 : result.status);
}

console.error(
  "aksir: Python 3.10+ is required but neither `python3` nor `python` was found on PATH.\n" +
    "Install Python from https://www.python.org/downloads/ and try again."
);
process.exit(2);
