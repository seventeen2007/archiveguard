"""POSIX descriptor-based, read-only directory traversal and integrity comparison."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

FORMAT = "archiveguard-v1"
POLICY = "default-secret-exclusions-v1"
SKIP_NAMES = {".git", ".ssh", ".gnupg", ".aws", ".netrc", ".npmrc", ".pypirc",
              ".ds_store", "credentials.json", "secrets.json", "id_rsa", "id_ed25519"}
SKIP_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".kdbx")
HASH_RE = re.compile(r"[0-9a-f]{64}\Z")


class ManifestError(ValueError):
    """Malformed manifest or unsupported operation."""


@dataclass(frozen=True)
class Entry:
    path: str
    size: int
    sha256: str

    def as_dict(self) -> dict[str, str | int]:
        return {"path": self.path, "size": self.size, "sha256": self.sha256}


@dataclass
class Scan:
    files: list[Entry]
    excluded: list[str]
    unsafe: list[dict[str, str]]


def excluded_name(name: str) -> bool:
    low = name.casefold()
    return (low in SKIP_NAMES or low == ".env" or low.startswith(".env.")
            or low.endswith(SKIP_SUFFIXES))


def validate_part(part: str) -> None:
    if not part or part in {".", ".."} or "\\" in part or "/" in part:
        raise ManifestError("unsafe path component")
    if ":" in part or any(ord(ch) < 32 or ord(ch) == 127 for ch in part):
        raise ManifestError("unsafe path component")
    try:
        part.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ManifestError("filename is not valid UTF-8") from exc


def validate_path(value: Any) -> str:
    if not isinstance(value, str):
        raise ManifestError("entry path must be a string")
    for part in value.split("/"):
        validate_part(part)
        if excluded_name(part):
            raise ManifestError("manifest contains an excluded path")
    return value


def _require_posix() -> None:
    if (os.name != "posix" or not hasattr(os, "O_NOFOLLOW")
            or not hasattr(os, "O_DIRECTORY") or os.open not in os.supports_dir_fd
            or os.stat not in os.supports_dir_fd or os.scandir not in os.supports_fd):
        raise ManifestError("secure descriptor-based traversal requires POSIX (Linux/macOS/Termux)")


def _signature(st: os.stat_result) -> tuple[int, ...]:
    return st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _file(fd: int, name: str, path: str, expected: os.stat_result) -> Entry:
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    child = os.open(name, flags, dir_fd=fd)
    try:
        before = os.fstat(child)
        if not stat.S_ISREG(before.st_mode) or _signature(expected) != _signature(before):
            raise ManifestError("file changed during scan")
        digest = hashlib.sha256()
        n = 0
        while True:
            data = os.read(child, 1024 * 1024)
            if not data:
                break
            digest.update(data)
            n += len(data)
        after = os.fstat(child)
        current = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if n != before.st_size or _signature(before) != _signature(after) or _signature(after) != _signature(current):
            raise ManifestError("file changed during scan")
        return Entry(path, n, digest.hexdigest())
    finally:
        os.close(child)


def scan(root: Path) -> Scan:
    """Read regular files only, never dereference symlinks, never write to root."""
    _require_posix()
    result = Scan([], [], [])
    dirflags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    rootfd = os.open(root, dirflags)
    def issue(path: str, reason: str) -> None:
        result.unsafe.append({"path": path, "reason": reason})
    def visit(fd: int, prefix: str) -> None:
        before = os.fstat(fd)
        with os.scandir(fd) as iterator:
            names = sorted(entry.name for entry in iterator)
        for name in names:
            path = f"{prefix}/{name}" if prefix else name
            if excluded_name(name):
                result.excluded.append(path)
                continue
            try:
                validate_part(name)
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode):
                    issue(path, "symlink not followed")
                elif stat.S_ISDIR(st.st_mode):
                    child = os.open(name, dirflags, dir_fd=fd)
                    try:
                        if _signature(st) != _signature(os.fstat(child)):
                            raise ManifestError("directory changed during scan")
                        visit(child, path)
                        now = os.stat(name, dir_fd=fd, follow_symlinks=False)
                        if _signature(now) != _signature(os.fstat(child)):
                            raise ManifestError("directory replaced during scan")
                    finally:
                        os.close(child)
                elif stat.S_ISREG(st.st_mode):
                    result.files.append(_file(fd, name, path, st))
                else:
                    issue(path, "not a regular file or directory")
            except (OSError, ManifestError, RecursionError) as exc:
                issue(path, str(exc))
        if _signature(before) != _signature(os.fstat(fd)):
            issue(prefix or ".", "directory changed during scan")
    try:
        visit(rootfd, "")
        if _signature(os.stat(root, follow_symlinks=False)) != _signature(os.fstat(rootfd)):
            issue(".", "root replaced during scan")
    finally:
        os.close(rootfd)
    result.files.sort(key=lambda x: x.path)
    result.excluded.sort()
    result.unsafe.sort(key=lambda x: (x["path"], x["reason"]))
    return result


def manifest(entries: list[Entry]) -> dict[str, Any]:
    return {"format": FORMAT, "exclusion_policy": POLICY, "files": [e.as_dict() for e in sorted(entries, key=lambda e:e.path)]}


def encode(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2) + "\n"


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = {}
    for key, value in pairs:
        if key in out:
            raise ManifestError("duplicate JSON field")
        out[key] = value
    return out


def load_manifest(path: Path) -> list[Entry]:
    _require_posix()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ManifestError("manifest must be a regular file")
        with os.fdopen(os.dup(fd), "r", encoding="utf-8") as stream:
            value = json.load(stream, object_pairs_hook=_unique_fields)
        if _signature(before) != _signature(os.fstat(fd)):
            raise ManifestError("manifest changed while reading")
    finally:
        os.close(fd)
    if (not isinstance(value, dict) or set(value) != {"format", "exclusion_policy", "files"}
            or value["format"] != FORMAT or value["exclusion_policy"] != POLICY
            or not isinstance(value["files"], list)):
        raise ManifestError("unknown or invalid manifest schema")
    seen: set[str] = set()
    entries = []
    for obj in value["files"]:
        if not isinstance(obj, dict) or set(obj) != {"path", "size", "sha256"}:
            raise ManifestError("invalid file entry")
        key = validate_path(obj["path"])
        size, sha = obj["size"], obj["sha256"]
        if key in seen:
            raise ManifestError("duplicate manifest path")
        if type(size) is not int or size < 0 or not isinstance(sha, str) or not HASH_RE.fullmatch(sha):
            raise ManifestError("invalid size or SHA-256")
        seen.add(key)
        entries.append(Entry(key, size, sha))
    for key in seen:
        parts = key.split("/")
        if any("/".join(parts[:i]) in seen for i in range(1, len(parts))):
            raise ManifestError("manifest path conflicts with an ancestor file")
    return entries


def verify(expected: list[Entry], observed: Scan) -> dict[str, Any]:
    old = {e.path: e for e in expected}
    new = {e.path: e for e in observed.files}
    changed = []
    for path in sorted(old.keys() & new.keys()):
        e, a = old[path], new[path]
        if e != a:
            changed.append({"path": path, "expected_size": e.size, "actual_size": a.size,
                            "expected_sha256": e.sha256, "actual_sha256": a.sha256})
    missing = sorted(old.keys() - new.keys())
    extra = sorted(new.keys() - old.keys())
    status = "error" if observed.unsafe else ("mismatch" if missing or extra or changed else "ok")
    return {"status": status, "missing": missing, "changed": changed, "extra": extra,
            "unsafe": observed.unsafe, "excluded": observed.excluded,
            "expected_count": len(old), "actual_count": len(new)}
