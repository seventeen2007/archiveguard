# Verification

- Runtime: Python 3.12.16, Linux POSIX environment.
- Command: `python -m unittest discover -s tests -v`.
- Result: **18 integration tests passed**, no failures or skips. Every integration test exercises `python -m archiveguard` as a real subprocess.
- Included demo: created a manifest for 3 synthetic files; human and JSON verification both returned exit code 0. JSON report had empty missing, changed, extra and unsafe lists.
- Synthetic mutation test: same-size content modification, missing file and extra file all detected together (exit 1).
- Safety tests: no manifest overwrite, no manifest inside root, directory and file symlinks rejected without following, FIFO rejected, symlink/FIFO manifest rejected, malformed/duplicate/conflicting paths rejected, secret-name exclusions enforced.
- No claim of Windows support. macOS/Android Termux behavior is not directly tested; secure POSIX support is checked at runtime. No concurrent filesystem attack simulation and no large-archive benchmark were performed. No publication or external service was tested.
