"""Offline checks on harmless build artifacts. No antivirus samples required."""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch


class GuardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.root = self.base / "dist & build"
        self.root.mkdir()
        self.page = self.root / "index.html"
        self.page.write_bytes(b"abc")
        self.manifest = self.base / "trusted.json"

    def guard(self, *args, code=0):
        from aksir.guard import main
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            result = main([str(self.root), "--json", *map(str, args)])
        self.assertEqual(result, code, out.getvalue())
        report = json.loads(out.getvalue())
        self.assertEqual(report["ok"], code == 0)
        return report

    def test_cli_inventory_is_not_a_malware_verdict(self):
        result = subprocess.run([sys.executable, "-B", "-m", "aksir", "guard",
                                 str(self.root), "--json"], capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "inventory")
        self.assertEqual(report["integrity"], "unverified")
        self.assertEqual(report["malware"], "not_requested")
        self.assertEqual(report["files"], 1)
        self.assertEqual(list(self.root.iterdir()), [self.page])

    def test_trusted_snapshot_detects_same_length_change_addition_and_deletion(self):
        original = self.root / ".hidden"
        original.touch()
        self.guard("--write-manifest", self.manifest)
        manifest = self.manifest.read_bytes()
        self.assertEqual(json.loads(manifest)["files"]["index.html"],
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertEqual(self.guard("--verify", self.manifest)["integrity"], "matched")
        self.page.write_bytes(b"abd")
        original.unlink()
        folder = self.root / "nested"
        folder.mkdir()
        (folder / "new.js").touch()
        report = self.guard("--verify", self.manifest, code=1)
        self.assertEqual(report["integrity"], "mismatch")
        self.assertEqual(report["added"], ["nested/new.js"])
        self.assertEqual(report["removed"], [".hidden"])
        self.assertEqual(report["changed"], ["index.html"])
        self.assertEqual(self.manifest.read_bytes(), manifest)

    def test_manifest_is_exclusive_and_external(self):
        self.manifest.write_bytes(b"existing")
        self.guard("--write-manifest", self.manifest, code=2)
        self.assertEqual(self.manifest.read_bytes(), b"existing")
        self.guard("--write-manifest", self.root / "bad.json", code=2)
        self.assertFalse((self.root / "bad.json").exists())

    def test_invalid_baselines_never_count_as_mismatches(self):
        for invalid in (b"[]", b"{", b'{"format":"aksir-sha256-v1","files":{}}',
                        b'{"format":"aksir-sha256-v1","files":{"../x":"bad"}}',
                        b'{"format":"aksir-sha256-v1","files":{},"files":{}}'):
            self.manifest.write_bytes(invalid)
            self.guard("--verify", self.manifest, code=2)

    def test_empty_directory_and_oversize_file_stop_creation(self):
        self.page.unlink()
        self.guard("--write-manifest", self.manifest, code=2)
        with self.page.open("wb") as stream:
            stream.truncate(16 * 1024 * 1024 + 1)
        self.guard("--write-manifest", self.manifest, code=2)
        self.assertFalse(self.manifest.exists())

    def test_directory_link_cannot_escape_root(self):
        target = self.base / "outside"
        target.mkdir()
        link = self.root / "alias"
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(target), str(link))
        else:
            link.symlink_to(target, target_is_directory=True)
        self.guard("--write-manifest", self.manifest, code=2)
        self.assertFalse(self.manifest.exists())
        self.root = link
        self.guard(code=2)

    def test_defender_inventory_and_fail_closed(self):
        with patch("aksir.guard._defender_path", return_value=Path("trusted/MpCmdRun.exe"), create=True):
            for status, result, code in [(0,"no_detection",0), (2,"alert_or_error",2), (5,"failed",2)]:
                with patch("subprocess.run", return_value=subprocess.CompletedProcess([],status,b"",b"")) as run:
                    report = self.guard("--engine","defender",code=code)
                self.assertEqual(report["malware"], result)
                self.assertEqual(run.call_args.args[0][1:], ["-Scan", "-ScanType", "3", "-File",
                                                           str(self.root), "-DisableRemediation"])

    def test_never_use_scanner_from_distribution(self):
        binary = self.root / ("clamscan.exe" if os.name == "nt" else "clamscan")
        binary.write_bytes(b"inert")
        binary.chmod(0o755)
        with patch.dict(os.environ, PATH=str(self.root)):
            result = self.guard("--engine", "clamav", code=2)
        self.assertEqual(result["malware"], "unavailable")

    def test_hard_link_is_not_a_release_file(self):
        (self.base / "alias").hardlink_to(self.page)
        self.guard("--write-manifest", self.manifest, code=2)
        self.assertFalse(self.manifest.exists())

    def test_inventory_change_during_scan_invalidates_verdict(self):
        def scan(cmd, **kwargs):
            self.page.unlink()
            return subprocess.CompletedProcess(cmd, 0, b"Scanned files: 1\nInfected files: 0\n", b"")

        with patch("aksir.guard._scanner", return_value=sys.executable), \
                patch("subprocess.run", side_effect=scan):
            report = self.guard("--engine", "clamav", "--write-manifest", self.manifest, code=2)
        self.assertEqual(report["malware"], "incomplete")
        self.assertFalse(self.manifest.exists())

    def test_clamav_verdicts_and_incomplete_scan(self):
        # The optional scanner is the sole external dependency.
        for rc, output, code, verdict in [
            (0, b"Scanned files: 1\nInfected files: 0\n", 0, "no_detection"),
            (0, b"Scanned files: 0\nInfected files: 0\n", 2, "incomplete"),
            (0, b"Scanned files: 1\nInfected files: 0\nTotal errors: 1\n", 2, "incomplete"),
            (0, b"", 2, "incomplete"),
            (1, b"index.html: Test FOUND\n", 1, "alert"),
            (2, b"database unavailable", 2, "failed"),
        ]:
            with self.subTest(verdict=verdict), patch("aksir.guard._scanner", return_value=sys.executable), \
                    patch("subprocess.run", return_value=subprocess.CompletedProcess([], rc, output, b"")):
                result = self.guard("--engine", "clamav", "--write-manifest", self.manifest, code=code)
                self.assertEqual(result["malware"], verdict)
                self.assertEqual(self.manifest.exists(), code == 0)
                if self.manifest.exists():
                    self.manifest.unlink()

    def test_timeout_blocks_baseline_creation(self):
        with patch("aksir.guard._scanner", return_value=sys.executable), \
                patch("subprocess.run", side_effect=subprocess.TimeoutExpired("clamscan", 120)):
            report = self.guard("--engine", "clamav", "--write-manifest", self.manifest, code=2)
        self.assertEqual(report["malware"], "timeout")
        self.assertFalse(self.manifest.exists())
