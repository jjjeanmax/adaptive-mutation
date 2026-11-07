#!/usr/bin/env python3
"""Safely reconstruct and verify the immutable lab03 r03 evidence archive.

Use `python restore_evidence.py --check-only` to verify all pieces, or
`python restore_evidence.py` to extract only archived results/ into this lab.
Existing files are never overwritten; mismatches are errors.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent
ARCHIVE_SHA256 = '88cca21cfaffc76a447f2e5b3421751a13c8ad0059ae265903937c7a3ba1f479'
PARTS = tuple(ROOT / 'evidence' / f'lab03_r03.zip.part{i:02d}' for i in range(12))
ARCHIVE_PREFIX = PurePosixPath('lab03_r03')


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check-only', action='store_true', help='verify only; do not extract')
    args = parser.parse_args()

    digest = hashlib.sha256()
    total = 0
    with tempfile.TemporaryFile() as temp:
        for part in PARTS:
            if not part.is_file():
                raise SystemExit(f'Missing evidence part: {part}')
            with part.open('rb') as inp:
                while True:
                    chunk = inp.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    digest.update(chunk)
                    temp.write(chunk)
        got = digest.hexdigest()
        if got != ARCHIVE_SHA256:
            raise SystemExit(f'Evidence SHA-256 mismatch: {got} != {ARCHIVE_SHA256}')
        temp.seek(0)
        restored, identical, records = 0, 0, 0
        with zipfile.ZipFile(temp) as archive:
            bad = archive.testzip()
            if bad:
                raise SystemExit(f'Evidence archive CRC error in: {bad}')
            for item in archive.infolist():
                path = PurePosixPath(item.filename)
                if path.is_absolute() or '..' in path.parts or not path.parts or path.parts[0] != str(ARCHIVE_PREFIX):
                    raise SystemExit(f'Unsafe archive member: {item.filename}')
                if len(path.parts) < 3 or path.parts[1] != 'results' or item.is_dir():
                    continue
                relative = Path(*path.parts[1:])
                records += 1
                target = ROOT / relative
                if args.check_only:
                    continue
                if target.exists():
                    if not target.is_file():
                        raise SystemExit(f'Existing path is not a file: {target}')
                    existing_sha = hashlib.sha256(target.read_bytes()).hexdigest()
                    with archive.open(item) as inp:
                        archive_sha = hashlib.sha256(inp.read()).hexdigest()
                    if existing_sha != archive_sha:
                        raise SystemExit(f'Refusing to overwrite different file: {target}')
                    identical += 1
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(item) as inp, target.open('xb') as out:
                    shutil.copyfileobj(inp, out)
                restored += 1
    print(json.dumps({
        'status': 'verified', 'archive_sha256': got, 'bytes': total,
        'result_files_in_archive': records, 'restored': restored,
        'already_identical': identical, 'check_only': args.check_only,
    }, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
