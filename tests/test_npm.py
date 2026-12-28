import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which("node"), "node not available")
class NpmLauncher(unittest.TestCase):
    def test_bundled_compiler_from_another_project(self):
        with tempfile.TemporaryDirectory() as folder:
            # The npm command must use its own compiler even inside a Python project.
            here = Path(folder)
            (here / "aksir.py").write_text("raise SystemExit(43)\n")
            args = ["node", str(ROOT / "packages/npm/bin/aksir.js"),
                    "quantum", str(ROOT / "examples/bell.json"), "--json"]
            result = subprocess.run(args, cwd=here, env=dict(os.environ, PYTHONPATH=folder),
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["probabilities"], {"00": 0.5, "11": 0.5})
