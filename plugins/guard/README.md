# Check a build before deployment

Install from this directory with Python 3.10+ via `python -m pip install .`.
Run `aksir-guard --help` or use `python aksir_guard.py --help` without installation.
This optional tool is independent of the compiler. To run its tests, use
`python -m unittest discover -v` here.

Run Guard from a trusted working directory with a static, local output tree.
Pause writers and exclude untrusted access during inspection and deployment.
Guard walks files without importing them and invokes a local scanner only
when requested. Check the scanner's own privacy, cloud and sample submission
settings. Guard does not change these settings or quarantine files.

```sh
# Inventory only. No malware check or comparison.
aksir-guard dist --json

# In a trusted build environment, after review, record this release once.
aksir-guard dist --write-manifest release.json --engine clamav --json

# At deployment, use a separately protected copy of the release manifest.
aksir-guard dist --verify release.json --engine clamav --json
```

The two manifest options also work without ClamAV. For a scanner-only check,
run `aksir-guard dist --engine clamav`. To gate deployment on **both** checks,
require the verification command above to exit 0, with `integrity=matched`
and `malware=no_detection`. Stop on either nonzero code.

| Exit | Meaning | Action |
| --- | --- | --- |
| 0 | Requested operation completed. A bare inventory only reports a count and manifest digest. | Confirm the intended checks ran. |
| 1 | Integrity mismatch or ClamAV alert, including configured heuristic alerts. | Hold the release. Review `added`, `changed` and `removed` or investigate with local ClamAV. |
| 2 | Invalid arguments, inaccessible or unsupported input, invalid baseline, unavailable scanner, failed or incomplete scan, or timeout. | Correct the issue and repeat the check. |

`--json` writes one report to stdout for valid commands. Progress goes to stderr.
`ok` indicates exit 0. Without an engine, `malware` is `not_requested`. A requested
scan can return `not_run` if preflight fails, `unavailable`, `failed`, `timeout`,
`incomplete`, `alert` or `no_detection`.

## Trust and scope

- `--write-manifest` exclusively creates a new file outside the build tree.
  Keep it in a trusted location, for example a protected release artifact.
  Use only manifests from successful runs. Guard never authenticates a
  manifest. Anyone who can replace both copies can hide a change.
- The manifest maps relative file names to SHA-256 digests, including hidden
  and empty files. `manifest_sha256` hashes the canonical inventory of the
  current tree. File permissions, empty directories, alternate streams and
  runtime behavior are outside the comparison. A trusted baseline can itself
  contain malware. Matching hashes cannot establish safety.
- The build must contain at least one regular file. Guard rejects symbolic
  links, Windows reparse points including junctions, hard-linked files and
  special files. Use a stable filesystem. Path checks and a second inventory
  after a negative scan cannot prevent concurrent replacement attacks.
- Limits are 4,096 entries including directories, 32 nested directories,
  512 characters per relative path, 16 MiB per file, 128 MiB total and 4 MiB
  per manifest. Use printable names without colons or backslashes.

## Local ClamAV

Install [ClamAV and its signature database](https://docs.clamav.net/manual/Usage/Scanning.html)
separately. Maintain the database with FreshClam outside Guard. Use a trusted
environment and an absolute installation directory on `PATH` outside the build
and separate from the current directory. Guard invokes `clamscan` directly,
with a 120-second timeout. ClamAV may use its own temporary storage.

Guard requests [clamscan options](https://github.com/Cisco-Talos/clamav/blob/main/docs/man/clamscan.1.in)
to refuse databases older than seven days and alert on encrypted containers
and selected scanning limits. Incompatible versions can fail the check.
Guard requires the scanner to report zero infections and a scanned file count
matching the number of nonempty build files. A tree with only empty files
cannot pass a requested scan. Even when the counts match, scanner limits and
signature coverage can leave threats undetected. Guard provides a one-time
check and has no real-time protection.


## Microsoft Defender on Windows

Run `aksir-guard dist --engine defender --json`. Aksir locates
MpCmdRun in system-known directories and requests a custom scan of the build
folder with remediation off for that scan. Real-time protection remains under
the operating system's control. Use current security intelligence.

Defender exit 2 is ambiguous. Guard reports **alert_or_error** and exits 2.
Hold the build and investigate in Windows Security. A return of zero means
the requested scan reported no outstanding detection. It cannot prove every
file was scanned or that the build is safe. See the
[Microsoft CLI reference](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus).
