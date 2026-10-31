#!/usr/bin/env python3
"""Archive ONLY the untracked local remainder of experiments/lab02 after git pull.

Dry-run by default. --apply moves the whole directory outside the repository,
without deleting files or merging experimental runs. Stop lab containers first.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

CANONICAL = 'article2-attack-state-lab-v02'


def archive(repository: Path, apply: bool = False) -> dict:
    repo = Path(repository).resolve(strict=True)
    actual = Path(subprocess.check_output(
        ['git', '-C', str(repo), 'rev-parse', '--show-toplevel'],
        text=True, stderr=subprocess.DEVNULL).strip()).resolve()
    if actual != repo:
        raise ValueError('Specify the repository root, not a subdirectory.')
    experiments = repo / 'experiments'
    if experiments.is_symlink():
        raise ValueError('Refusing a symlinked experiments directory.')
    metadata = json.loads((experiments / CANONICAL / 'lab.json').read_text())
    if (metadata.get('canonical_path') != 'experiments/' + CANONICAL
            or metadata.get('lab_id') != 'lab02'):
        raise ValueError('Update main first: canonical lab02 metadata is missing.')
    tracked = subprocess.check_output([
        'git', '-C', str(repo), 'ls-files', '--cached', '-z', '--', 'experiments/lab02'])
    if tracked:
        raise ValueError('experiments/lab02 still contains tracked files. Do not move it; update main first.')
    source = experiments / 'lab02'
    if source.is_symlink():
        raise ValueError('Refusing a symlinked source directory.')
    if not source.exists():
        return {'changed': False, 'reason': 'No local duplicate remains.'}
    if not source.is_dir():
        raise ValueError('Expected a directory at experiments/lab02.')
    backup_root = repo.parent / (repo.name + '-local-backups')
    if backup_root.is_symlink():
        raise ValueError('Refusing a symlinked backup directory.')
    if not apply:
        return {'changed': False, 'dry_run': True, 'source': str(source),
                'backup_parent': str(backup_root), 'action': 'Move all files unchanged; no deletion.'}
    backup_root.mkdir(mode=0o700, exist_ok=True)
    destination = Path(tempfile.mkdtemp(prefix='lab02-', dir=backup_root)) / 'lab02'
    # Atomic on the same filesystem; a cross-device error leaves the source intact.
    os.rename(source, destination)
    return {'changed': True, 'source': str(source), 'backup': str(destination)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument('--apply', action='store_true', help='Move the untracked remainder; default only prints a plan.')
    args = parser.parse_args()
    try:
        print(json.dumps(archive(args.repository, args.apply), ensure_ascii=False, indent=2))
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f'Archive not performed: {exc}\n')


if __name__ == '__main__':
    main()
