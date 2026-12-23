"""SHA-256 of every file of article5/ and common/ (line ends normalised to LF).

    python -B checksums.py --write     # rewrite SHA256.json
    python -B checksums.py             # verify; exit code 1 on any difference
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TARGET = HERE / "SHA256.json"


def current() -> dict[str, str]:
    result = {}
    for folder in (HERE, ROOT / "common"):
        for path in sorted(folder.rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts or path == TARGET:
                continue
            data = path.read_bytes().replace(b"\r\n", b"\n")
            result[path.relative_to(ROOT).as_posix()] = hashlib.sha256(data).hexdigest()
    return result


def main() -> int:
    now = current()
    if "--write" in sys.argv[1:]:
        TARGET.write_text(json.dumps(now, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        print("written", len(now), "files")
        return 0
    stored = json.loads(TARGET.read_text(encoding="utf-8"))
    different = sorted(name for name in set(now) | set(stored) if now.get(name) != stored.get(name))
    print("files", len(now), "different", len(different))
    for name in different:
        print("  ", name)
    return 1 if different else 0


if __name__ == "__main__":
    raise SystemExit(main())
