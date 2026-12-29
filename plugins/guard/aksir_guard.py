"""Local integrity checks and optional ClamAV for a static build directory."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


FORMAT = "aksir-sha256-v1"
MIB = 1024 * 1024
MAX_ENTRIES = 4096
MAX_MANIFEST = 4 * MIB


def _progress(message: str) -> None:
    print(f"guard: {message}", file=sys.stderr, flush=True)


def _metadata(path: Path) -> os.stat_result:
    info = path.lstat()
    if (stat.S_ISLNK(info.st_mode) or
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError(f"link or reparse point refused: {path.name!r}")
    return info


def _directory(path: Path) -> Path:
    # Check components before resolution so an explicit link is never silently
    # converted to a trusted path. Allow ordinary relative paths such as ../dist.
    current = Path.cwd()
    for part in path.absolute().parts:
        current /= part
        if not stat.S_ISDIR(_metadata(current).st_mode):
            raise ValueError("expected a directory")
    return current.resolve(strict=True)


def _regular(path: Path, info: os.stat_result):
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError(f"special file or hard link refused: {path.name!r}")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags | getattr(os, "O_NONBLOCK", 0))
    stream = os.fdopen(fd, "rb")
    if not os.path.samestat(info, os.fstat(fd)):
        stream.close()
        raise ValueError("file replaced during inspection")
    return stream


def _valid_name(name: str) -> bool:
    return (0 < len(name) <= 512 and name.isprintable()
            and "\\" not in name and ":" not in name
            and all(part not in ("", ".", "..") for part in name.split("/")))


def _inventory(root: Path) -> tuple[dict[str, str], int]:
    files = {}
    pending = [root]
    entries = total = nonempty = 0
    while pending:
        directory = pending.pop()
        _metadata(directory)
        with os.scandir(directory) as children:
            for child in children:
                entries += 1
                if entries > MAX_ENTRIES:
                    raise ValueError("more than 4096 directory entries")
                path = Path(child.path)
                name = path.relative_to(root).as_posix()
                if not _valid_name(name) or name.count("/") > 32:
                    raise ValueError("unsupported file name or depth")
                info = _metadata(path)
                if stat.S_ISDIR(info.st_mode):
                    pending.append(path)
                    continue
                total += info.st_size
                if info.st_size > 16 * MIB or total > 128 * MIB:
                    raise ValueError("size limit exceeded (16 MiB/file, 128 MiB total)")
                with _regular(path, info) as stream:
                    data = stream.read(info.st_size + 1)
                    if len(data) != info.st_size or os.fstat(stream.fileno()).st_mtime_ns != info.st_mtime_ns:
                        raise ValueError("file changed during inspection")
                files[name] = hashlib.sha256(data).hexdigest()
                nonempty += bool(data)
                if len(files) % 512 == 0:
                    _progress(f"hashed {len(files)} files")
    if not files:
        raise ValueError("empty build directory")
    return files, nonempty


def _unique(pairs: list) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate manifest key")
    return obj


def _baseline(path: Path) -> dict[str, str]:
    with _regular(path, _metadata(path)) as stream:
        raw = stream.read(MAX_MANIFEST + 1)
    if len(raw) > MAX_MANIFEST:
        raise ValueError("manifest exceeds 4 MiB")
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    if not isinstance(doc, dict) or set(doc) != {"format", "files"} or doc["format"] != FORMAT:
        raise ValueError("invalid manifest format")
    files = doc["files"]
    if not isinstance(files, dict) or not 1 <= len(files) <= MAX_ENTRIES:
        raise ValueError("invalid manifest inventory")
    for name, digest in files.items():
        if not _valid_name(name) or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError("invalid manifest entry")
    return files


def _scanner(root: Path) -> str | None:
    # Never implicitly search the working directory or run a shell wrapper.
    name = "clamscan.exe" if os.name == "nt" else "clamscan"
    for entry in os.get_exec_path():
        if not Path(entry).is_absolute():
            continue
        candidate = Path(entry) / name
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            continue
        binary = candidate.resolve(strict=True)
        if binary.is_relative_to(root) or binary.parent == Path.cwd().resolve():
            continue
        if os.name != "nt" or binary.suffix.lower() == ".exe":
            return str(binary)
    return None


def _defender_path() -> Path | None:
    """Use system known folders, never a command from PATH or the build."""
    if os.name != "nt":
        return None
    import ctypes

    def known_folder(csidl):
        buf = ctypes.create_unicode_buffer(260)
        if ctypes.windll.shell32.SHGetFolderPathW(None, csidl, None, 0, buf) != 0:
            raise ValueError("cannot identify system folders")
        return Path(buf.value)

    platform = known_folder(0x23) / "Microsoft/Windows Defender/Platform"
    versions = [p for p in platform.glob("*/MpCmdRun.exe")
                if re.fullmatch(r"\d+(?:[.-]\d+)+", p.parent.name)]
    versions.sort(key=lambda p: tuple(map(int, re.split(r"[.-]", p.parent.name))), reverse=True)
    for binary in versions + [known_folder(0x26) / "Windows Defender/MpCmdRun.exe"]:
        if binary.is_file() and binary.resolve(strict=True) == binary:
            return binary
    return None


def _defender(root: Path) -> str:
    binary = _defender_path()
    if not binary or binary.is_relative_to(root):
        return "unavailable"
    # A folder-only scan, without changing protection settings or user files.
    command = [str(binary), "-Scan", "-ScanType", "3", "-File", str(root), "-DisableRemediation"]
    try:
        result = subprocess.run(command, cwd=binary.parent, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    except subprocess.TimeoutExpired:
        return "timeout"
    except OSError:
        return "failed"
    # Microsoft documents both unremediated detections and scan failures as 2.
    return {0: "no_detection", 2: "alert_or_error"}.get(result.returncode, "failed")


def _clamav(root: Path, nonempty: int) -> str:
    binary = _scanner(root)
    if not binary:
        return "unavailable"
    cmd = [binary, "--stdout", "--recursive", "--infected", "--follow-dir-symlinks=0",
           "--follow-file-symlinks=0", "--max-dir-recursion=64", "--max-filesize=32M",
           "--alert-exceeds-max=yes", "--alert-encrypted=yes", "--fail-if-cvd-older-than=7",
           str(root)]
    try:
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                                cwd=Path(binary).parent, timeout=120)
    except subprocess.TimeoutExpired:
        return "timeout"
    except OSError:
        return "failed"
    if result.returncode == 1:
        return "alert"
    if result.returncode:
        return "failed"
    # ClamAV excludes empty files from its summary. Reject silent skips.
    lines = result.stdout.splitlines()
    if (not nonempty or f"Scanned files: {nonempty}".encode() not in lines
            or b"Infected files: 0" not in lines
            or any(line.startswith(b"Total errors:") for line in lines)):
        return "incomplete"
    return "no_detection"


def _check(args: argparse.Namespace, report: dict) -> int:
    root = _directory(args.folder)
    manifest = args.verify or args.write_manifest
    if manifest:
        if not _valid_name(manifest.name):
            raise ValueError("invalid manifest name")
        manifest = _directory(manifest.parent) / manifest.name
        if manifest.is_relative_to(root):
            raise ValueError("keep the manifest outside the build folder")
    expected = _baseline(manifest) if args.verify else None
    files, nonempty = _inventory(root)
    report["files"] = len(files)
    raw = (json.dumps({"format": FORMAT, "files": files}, sort_keys=True) + "\n").encode()
    report["manifest_sha256"] = hashlib.sha256(raw).hexdigest()
    if expected:
        report.update(added=sorted(files.keys() - expected.keys()),
                      removed=sorted(expected.keys() - files.keys()),
                      changed=sorted(k for k in expected.keys() & files.keys() if files[k] != expected[k]))
        report["integrity"] = "matched" if files == expected else "mismatch"
    if args.engine:
        report["engine"] = args.engine
        _progress(f"running {args.engine} on {len(files)} files (120 s timeout)")
        verdict = report["malware"] = (_defender(root) if args.engine == "defender"
                                       else _clamav(root, nonempty))
        if verdict == "alert":
            report["status"] = "alert"
            return 1
        if verdict != "no_detection":
            if args.engine == "defender":
                raise ValueError(f"Defender {verdict}. Inspect the folder using Windows Security before release.")
            raise ValueError(f"ClamAV {verdict}, check clamscan and its signature database")
        try:
            if _inventory(root)[0] != files:
                raise ValueError("build changed while ClamAV was running")
        except (ValueError, OSError):
            report.update(malware="incomplete", integrity="unverified")
            raise
    if report["integrity"] == "mismatch":
        report["status"] = "mismatch"
        return 1
    if args.write_manifest:
        if len(raw) > MAX_MANIFEST:
            raise ValueError("manifest exceeds 4 MiB")
        with manifest.open("xb") as stream:
            stream.write(raw)
        report["integrity"] = "created"
    report["status"] = "completed" if manifest or args.engine else "inventory"
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="aksir-guard", allow_abbrev=False,
                                     description="Inventory a static build. Scanning requires --engine clamav or defender.")
    parser.add_argument("folder", type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--write-manifest", type=Path, metavar="FILE", help="record a trusted build outside the folder")
    group.add_argument("--verify", type=Path, metavar="FILE", help="compare with a trusted manifest")
    parser.add_argument("--engine", choices=["clamav", "defender"], help="run a local scanner on the folder")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    report = {"status": "error", "integrity": "unverified",
              "malware": "not_run" if args.engine else "not_requested"}
    _progress("checking build directory")
    try:
        code = _check(args, report)
    except (ValueError, OSError, RecursionError) as exc:
        report["error"] = exc.strerror if isinstance(exc, OSError) else str(exc)
        code = 2
    report["ok"] = code == 0
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        for key, value in report.items():
            print(f"{key}: {json.dumps(value)}")
    return code


def cli():
    return main(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(cli())
