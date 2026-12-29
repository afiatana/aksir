"""Keep the delivered CLI versions aligned across packaging systems."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest

import aksir

ROOT = Path(__file__).resolve().parents[1]


class ReleaseTest(unittest.TestCase):
    def test_versions_match_all_manifests_and_bundled_cli(self):
        package = json.loads((ROOT/"packages/npm/package.json").read_text(encoding="utf-8"))
        self.assertEqual(package["version"], aksir.__version__)
        for file in ("pyproject.toml","packages/crate/Cargo.toml"):
            contents = (ROOT/file).read_text(encoding="utf-8")
            self.assertEqual(re.search(r'^version\s*=\s*"([^"]+)"', contents, re.M)[1], aksir.__version__)
        commands = [[sys.executable,"-m","aksir"]]
        if shutil.which("node"):
            commands.append(["node","packages/npm/bin/aksir.js"])
        for cmd in commands:
            run = subprocess.run([*cmd,"--version"],cwd=ROOT,text=True,capture_output=True)
            self.assertEqual(run.returncode,0,run.stderr)
            self.assertEqual(run.stdout.strip(),f"aksir {aksir.__version__}")

    def test_landing_shows_current_release_and_links_live_checks(self):
        html = (ROOT / "site/index.html").read_text(encoding="utf-8")
        badge = re.search(r'<a class="version"[^>]*>([^<]+)</a>', html)[1]
        self.assertEqual(badge, f"v{aksir.__version__} alpha")
        self.assertIn(f"Explore v{aksir.__version__} ", html)
        self.assertIn('href="https://github.com/afiatana/aksir/actions/workflows/ci.yml"', html)
        self.assertNotRegex(html, r"\d+ tests green")

    def test_npm_requires_node_24_for_generated_sqlite_servers(self):
        manifest = json.loads((ROOT / "packages/npm/package.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["engines"]["node"], ">=24")
        self.assertIn("Node >= 24", (ROOT / "packages/npm/README.md").read_text(encoding="utf-8"))
