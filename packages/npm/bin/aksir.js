#!/usr/bin/env node
"use strict";
// Aksir npm shim: the reference compiler is Python (zero dependencies).
// This package bundles the Python sources under ../python and runs them
// with the system python3 (>= 3.10). No npm dependencies.
const { spawnSync } = require("node:child_process");
const path = require("node:path");

const pythonDir = path.join(__dirname, "..", "python");
// On Windows python3 may be a Store alias. Probe interpreters separately
// so a failed build or patch is never retried with a different interpreter.
const candidates = process.platform === "win32"
  ? [["python"], ["py", "-3"], ["python3"]]
  : [["python3"], ["python"]];
const launch = [
  "import os, runpy, sys",
  "sys.path.insert(0, sys.argv.pop(1))",
  "os.chdir(sys.argv.pop(1))",
  "runpy.run_module('aksir', run_name='__main__', alter_sys=True)",
].join("; ");

for (const [candidate, ...flags] of candidates) {
  // Only use the bundled compiler and standard library. Ignore project
  // imports, PYTHONPATH and user site hooks, preserving relative file paths.
  const args = [...flags, "-I", "-S", "-X", "utf8", "-c"];
  const probe = spawnSync(candidate, [
    ...args, "import sys; sys.exit(sys.version_info < (3, 10))",
  ], { cwd: __dirname, stdio: "ignore", timeout: 5000 });
  if (probe.status !== 0) continue;

  const result = spawnSync(candidate, [
    ...args, launch, pythonDir, process.cwd(), ...process.argv.slice(2),
  ], { cwd: __dirname, stdio: "inherit" });
  if (result.error) console.error("aksir:", result.error.message);
  process.exit(result.status ?? 2);
}

console.error("aksir: Python 3.10+ is required on PATH. See https://www.python.org/downloads/");
process.exit(2);
