# ArchiveGuard

A small, deterministic SHA-256 integrity checker for backups, shared archives and exported folders. It creates a human-readable JSON manifest and compares a directory against it later without modifying any archived file. This is an independent portfolio demonstration, developed with AI assistance; it represents no claim of commercial client experience or external deployment.

## Quick start

Requires **Python 3.10+ on POSIX (Linux/macOS/Termux)**. No runtime third-party dependencies. Windows is intentionally unsupported because this implementation relies on descriptor-based non-following filesystem calls.

From the repository root:

```sh
python -m archiveguard create demo -o manifest.json
python -m archiveguard verify demo -m manifest.json
python -m archiveguard verify demo -m manifest.json --json
python -m unittest discover -s tests -v
```

For an installed console command, optionally use `python -m pip install .` in a virtual environment (setuptools is the build dependency). The module command above needs no installation.

## Try a change safely

This uses **a disposable copy of synthetic data**, not your real backups:

```sh
tmp="$(mktemp -d)"
cp -r demo "$tmp/archive"
python -m archiveguard create "$tmp/archive" -o "$tmp/manifest.json"
python -m archiveguard verify "$tmp/archive" -m "$tmp/manifest.json"
printf 'updated\n' >> "$tmp/archive/notes.txt"
python -m archiveguard verify "$tmp/archive" -m "$tmp/manifest.json" --json
```

The final command returns exit code 1, reports the changed file, its expected/actual SHA-256 and size, and preserves the archive and manifest. Use a new output filename for a fresh baseline. Existing manifests are never overwritten by `create`.

## Features

- SHA-256 streamed in 1 MiB chunks; deterministic sorted, UTF-8-safe JSON without timestamps or absolute paths.
- Missing, changed (size or hash), and extra regular files are reported in text or JSON.
- A strict versioned schema rejects malformed hashes, duplicate fields/paths, conflicting ancestor file paths, absolute paths, parent traversal and unsupported path characters.
- Directory descriptor traversal uses `O_NOFOLLOW`, checks file identity and timestamps before and after hashing, and rejects symlinks, devices, FIFOs and other nonregular entries rather than following or opening their targets.
- Both commands require the manifest outside the scanned root to avoid self-inclusion. Directory scans do not write inside the root. Verification rejects symlink and nonregular manifest files.
- Basic default secret exclusions, applied identically during creation and verification.

### Exit status

| Code | Result |
| --- | --- |
| 0 | Manifest created, or verification successful |
| 1 | One or more missing, changed or extra files |
| 2 | Invalid arguments, inaccessible files, invalid manifest, symlink/special file, detected concurrent modification, or other unsafe operation |

`verify --json` produces a structured report even on an integrity mismatch or operational error (argument parsing errors are conventional argparse usage errors).

## Manifest format

```json
{
  "exclusion_policy": "default-secret-exclusions-v1",
  "files": [
    {
      "path": "example.txt",
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "size": 0
    }
  ],
  "format": "archiveguard-v1"
}
```

The manifest excludes empty directories and metadata such as ownership, permissions and timestamps. It also excludes case-insensitively: `.git`, `.ssh`, `.gnupg`, `.aws`, `.netrc`, `.npmrc`, `.pypirc`, `.DS_Store`, `.env`, `.env.*`, `credentials.json`, `secrets.json`, `id_rsa`, `id_ed25519`, and names ending in `.pem`, `.key`, `.p12`, `.pfx`, or `.kdbx`. These exclusions are listed by path in verification reports. Excluded trees are never traversed. This is a heuristic, **not a secret scanner**: do not scan sensitive directories merely because of this policy.

## Security and limitations

The manifest itself is not signed or authenticated. SHA-256 detects content changes relative to a trusted manifest; it does not establish authorship or protect against an attacker who can replace both. Keep trusted manifests separately under appropriate access control. Filesystem permissions still apply. Files concurrently edited while scanning may be reported as unsafe, but a scan is not an atomic snapshot; quiesce the source or use a filesystem snapshot for stronger guarantees. Hardlinks within the chosen root are read as regular files and hashed separately. Mount points are traversed as part of the explicitly selected directory. Filenames with control characters, colon, backslash or invalid UTF-8 are rejected to preserve portable manifest paths. No filesystem repair or deletion is attempted.

## Tests

The integrated unittest suite launches the CLI entry point as a subprocess, uses temporary synthetic fixtures, and covers deterministic output, same-size changes, missing/extra, exclusion policy, malformed manifests, symlinks, FIFO rejection, no overwrite, root containment, UTF-8 names and empty files. See `TEST_RESULTS.md` for the actual local test run.

MIT licensed.
