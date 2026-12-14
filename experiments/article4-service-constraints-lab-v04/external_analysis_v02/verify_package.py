#!/usr/bin/env python3
"""Check this report package's recorded file sizes and hashes; no network or data mutation."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path


def main() -> None:
    root = Path(__file__).resolve().parent
    manifest = json.loads((root / "RELEASE_MANIFEST.json").read_text(encoding="utf-8"))
    mismatches = []
    for row in manifest["files"]:
        path = (root / row["path"]).resolve()
        if not path.is_relative_to(root):
            raise ValueError(f"Path outside package: {row['path']}")
        if not path.is_file():
            mismatches.append({"path": row["path"], "reason": "missing"})
            continue
        data = path.read_bytes()
        if len(data) != row["bytes"] or hashlib.sha256(data).hexdigest() != row["sha256"]:
            mismatches.append({"path": row["path"], "reason": "size_or_hash"})
    print(json.dumps({"checked_files": len(manifest["files"]), "mismatches": mismatches}, indent=2))
    if mismatches:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
