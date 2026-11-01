#!/usr/bin/env python3
"""Read-only preflight for the main-branch r06 protocol, not the ZIP variant.

Git blob identifiers below refer to the reviewed main commit c7a4934. They check
version consistency, not scientific validity. No files, Git refs or data change.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import sys

MODEL_SHA256 = '79f1718de454bb5322161519951da608d2bf565dbbd5a91c737daada23c128e7'
EXPECTED_GIT_BLOBS = {
    'FINAL_PROTOCOL.json': '26d4ee604fd5067399b82a0166ce0095ba96ecbb',
    'final_validation.py': 'a62a77fc6c8e78316eb8e688491dc6c88612d96d',
    'final_stats.py': 'fc66cc29c0426daf998021e51456f431d3410f11',
    'run_final_validation.sh': 'bd22a29f8165808f35a9644ff13a720f4ec82b78',
    'method.py': '6b6c0083c152825b8ff563c011f83888ed3f3043',
    'online.py': '8276f088c0d0022d4e9f072d6fe82bd00d21c542',
    'testbed.py': '29fdc603981e4105eef64a11f553abbe176557f6',
    'design.py': 'f2d512ee6edcd1ea29bbf50f1422dc0dd2e5e696',
    'diagnostics.py': '635b92630bb3dc606bab36d2c2d40a5eec839bd4',
    'Dockerfile': '8e45c841fc169119e2300626931763c50f7c3737',
    'compose.final.yaml': '28ba51b5dddf75c11d855610ae4092eabbd3754d',
    'requirements.txt': 'f8c52fbb464d1ce17380b1450a954b25918e7459',
}


def git_blob_id(data: bytes) -> str:
    return hashlib.sha1(b'blob ' + str(len(data)).encode('ascii') + b'\0' + data).hexdigest()


def inspect_sources(root: Path, expected: dict[str, str]) -> list[str]:
    problems = []
    for name, wanted in expected.items():
        path = root / name
        if path.is_symlink() or not path.is_file():
            problems.append(f'{name}: missing regular file or symbolic link')
            continue
        try:
            actual = git_blob_id(path.read_bytes())
        except OSError as exc:
            problems.append(f'{name}: {exc}')
            continue
        if actual != wanted:
            problems.append(f'{name}: differs from the reviewed main version')
    return problems


def find_frozen_model(root: Path, expected_sha: str = MODEL_SHA256) -> Path | None:
    candidates = [root / 'frozen_r05_models.json']
    candidates.extend(sorted((root / 'results').glob('*/models.json')))
    for path in candidates:
        try:
            if path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == expected_sha:
                return path
        except OSError:
            continue
    return None


def main() -> int:
    if len(sys.argv) > 1:
        print('Usage: python3 check_final_setup.py (read-only; no arguments)', file=sys.stderr)
        return 2
    root = Path(__file__).resolve().parent
    problems = inspect_sources(root, EXPECTED_GIT_BLOBS)
    if problems:
        print('STOP: incompatible or incomplete laboratory files:', file=sys.stderr)
        for problem in problems:
            print('  ' + problem, file=sys.stderr)
        print('Keep local changes and results. Do not apply the ZIP installer over main.', file=sys.stderr)
        return 2
    model = find_frozen_model(root)
    if model is None:
        print('STOP: original r05 models.json not found under results/*/models.json '
              'or frozen_r05_models.json.', file=sys.stderr)
        print('Expected SHA-256: ' + MODEL_SHA256, file=sys.stderr)
        print('Keep or restore the original r05 results; do not retrain a replacement.', file=sys.stderr)
        return 2
    protocol = json.loads((root / 'FINAL_PROTOCOL.json').read_text(encoding='utf-8'))
    print('OK: main-branch source files are consistent; original r05 model found.')
    print('Protocol: ' + protocol['protocol_id'])
    print('Planned runs: ' + str(6 * 2 * protocol['repeats_per_scenario'] * len(protocol['profiles'])))
    print('Methods: P1-reaction, P0-matched, B1-reaction-gated, B1-base-gated')
    print('Model: ' + str(model))
    print('No files changed; no experiment started.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
