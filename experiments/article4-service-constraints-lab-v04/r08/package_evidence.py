"""Hash the actual r08 evidence files, retaining incomplete attempts as such."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, required=True)
    args = parser.parse_args()
    root = args.evidence.resolve()
    if not root.is_dir():
        raise SystemExit('No attempt evidence exists')
    files = {}
    for path in sorted(root.rglob('*')):
        if path.is_symlink():
            raise ValueError('Evidence cannot contain symlinks')
        if path.is_file() and path.name != 'evidence_manifest.json':
            payload = path.read_bytes()
            files[path.relative_to(root).as_posix()] = {'bytes': len(payload), 'sha256': hashlib.sha256(payload).hexdigest()}
    state_path = root / 'series_state.json'
    state = json.loads(state_path.read_text()) if state_path.exists() else {'status': 'unavailable'}
    value = {'schema': 'r08-evidence-manifest-v1', 'packaged_utc': datetime.now(timezone.utc).isoformat(),
             'attempt_status': state.get('status'), 'observed_windows': state.get('observed_windows'),
             'raw_window_files': sum(p.endswith('.json.gz') and p.startswith('data/') for p in files),
             'files': files, 'new_physical_windows_created_by_packaging': 0}
    target = root / 'evidence_manifest.json'
    if target.exists():
        raise ValueError('Do not replace an existing evidence manifest')
    target.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'files': len(files), 'raw_window_files': value['raw_window_files'], 'status': value['attempt_status']}))


if __name__ == '__main__':
    main()
