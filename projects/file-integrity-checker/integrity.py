#!/usr/bin/env python3
"""Record SHA-256 hashes of a directory and report later changes."""
import argparse
import hashlib
import json
import sys
from pathlib import Path


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot(root):
    """Map relative path -> hash for every regular file. Symlinks are skipped."""
    root = Path(root)
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {root}")
    return {
        p.relative_to(root).as_posix(): sha256(p)
        for p in sorted(root.rglob("*"))
        if p.is_file() and not p.is_symlink()
    }


def compare(old, new):
    return {
        "added": sorted(new.keys() - old.keys()),
        "removed": sorted(old.keys() - new.keys()),
        "modified": sorted(k for k in old.keys() & new.keys() if old[k] != new[k]),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["baseline", "check"])
    parser.add_argument("directory")
    parser.add_argument("baseline_file", help="keep this outside the monitored directory")
    args = parser.parse_args()
    current = snapshot(args.directory)
    if args.action == "baseline":
        Path(args.baseline_file).write_text(json.dumps(current, indent=2))
        print(f"Recorded {len(current)} files.")
        return 0
    changes = compare(json.loads(Path(args.baseline_file).read_text()), current)
    for kind, paths in changes.items():
        for path in paths:
            print(f"{kind.upper()}: {path!r}")
    if not any(changes.values()):
        print("No changes.")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
