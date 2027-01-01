"""Command-line entry point. Exit 0 success, 1 mismatch, 2 operational/unsafe input."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from . import __version__
from .core import ManifestError, encode, load_manifest, manifest, scan, verify


def _outside(root: Path, output: Path) -> None:
    # All manifest paths must be outside the scanned root to avoid self-inclusion.
    if output.resolve().is_relative_to(root.resolve()):
        raise ManifestError("manifest must be outside the scanned directory")


def _human(report: dict) -> str:
    lines = [f"Integrity: {report['status'].upper()}",
             f"Expected {report['expected_count']} file(s); found {report['actual_count']}."]
    for category in ("missing", "changed", "extra", "unsafe", "excluded"):
        for item in report[category]:
            label = item if isinstance(item, str) else item["path"]
            # JSON escaping prevents terminal control sequences and ambiguous names.
            desc = json.dumps(label, ensure_ascii=True)
            if category == "unsafe":
                desc += ": " + json.dumps(item["reason"], ensure_ascii=True)
            if category == "changed":
                desc += f" (size {item['expected_size']} -> {item['actual_size']})"
            lines.append(f"{category.upper():8} {desc}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify archive contents with deterministic SHA-256 manifests.")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="action", required=True)
    create = sub.add_parser("create", help="write a manifest; never overwrite an existing file")
    create.add_argument("root", type=Path)
    create.add_argument("-o", "--output", required=True, type=Path)
    check = sub.add_parser("verify", help="report changes against a manifest")
    check.add_argument("root", type=Path)
    check.add_argument("-m", "--manifest", required=True, type=Path)
    check.add_argument("--json", action="store_true", help="machine-readable report")
    args = parser.parse_args(argv)
    try:
        target = args.output if args.action == "create" else args.manifest
        _outside(args.root, target)
        if args.action == "create":
            result = scan(args.root)
            if result.unsafe:
                for item in result.unsafe:
                    print("Unsafe: " + json.dumps(item, ensure_ascii=True), file=sys.stderr)
                return 2
            serialized = encode(manifest(result.files))
            # Exclusive creation rejects existing destinations, including symlinks.
            with args.output.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(serialized)
            print(f"Created manifest for {len(result.files)} file(s); {len(result.excluded)} excluded.")
            return 0
        expected = load_manifest(args.manifest)
        result = verify(expected, scan(args.root))
        print(encode(result).rstrip() if args.json else _human(result))
        return {"ok": 0, "mismatch": 1, "error": 2}[result["status"]]
    except (OSError, ValueError, UnicodeError, RecursionError) as exc:
        if getattr(args, "json", False):
            print(encode({"status": "error", "error": str(exc)}).rstrip())
        else:
            print("Error: " + json.dumps(str(exc), ensure_ascii=True), file=sys.stderr)
        return 2
