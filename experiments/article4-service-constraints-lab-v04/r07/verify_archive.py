"""Restore completed r07 evidence and compare an independent reanalysis bytewise.

This publication utility runs no service and creates no measurement windows.
It is separate from the registered execution and analysis criteria.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--destination', type=Path, required=True)
    args = parser.parse_args()
    destination = args.destination.resolve()
    if destination.exists():
        raise ValueError('A fresh restoration directory is required')
    spec = importlib.util.spec_from_file_location('r07_restore_only', HERE / 'restore_evidence.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    first = module.restore(HERE / 'evidence_manifest.json', destination)
    repeated = module.restore(HERE / 'evidence_manifest.json', destination)
    if not first['verified'] or not repeated['verified'] or repeated['created'] != 0:
        raise ValueError('Restoration did not verify or is not idempotent')
    out = destination / 'recomputed'
    result = subprocess.run([sys.executable, str(destination / 'r07/analyze.py'),
                             '--stage', 'all', '--out', str(out)],
                            capture_output=True, text=True, check=True)
    (destination / 'reanalysis_stdout.txt').write_text(result.stdout)
    summary = json.loads((out / 'summary.json').read_text())
    if not summary['audit_passed'] or not summary['assigned_lifecycle_fully_accounted']:
        raise ValueError('Restored independent analysis did not complete successfully')
    saved = destination / 'r07/analysis_final'
    regenerated = sorted(p.relative_to(out) for p in out.rglob('*') if p.is_file())
    originals = sorted(p.relative_to(saved) for p in saved.rglob('*')
                       if p.is_file() and p.name != 'paper_summary.json')
    if regenerated != originals or not regenerated:
        raise ValueError('Regenerated core file set differs')
    checks = []
    for relative in regenerated:
        actual = sha(out / relative)
        if actual != sha(saved / relative):
            raise ValueError('Reanalysis differs: ' + str(relative))
        checks.append({'path': relative.as_posix(), 'sha256': actual, 'byte_identical': True})
    manifest = json.loads((HERE / 'evidence_manifest.json').read_text())
    report = {
        'verified_at_utc': datetime.now(timezone.utc).isoformat(),
        'archive': manifest['archive'], 'archive_files_verified': first['files'],
        'restoration_idempotent': True, 'repeat_restore_created': repeated['created'],
        'independent_reanalysis_passed': True,
        'observed_windows': summary['observed_windows'],
        'unexecuted_conditional_windows': summary['unexecuted_conditional_windows'],
        'regenerated_core_files': len(checks), 'all_core_files_byte_identical': True,
        'editorial_summary_not_counted': 'paper_summary.json',
        'new_physical_windows': 0, 'checks': checks,
    }
    (HERE / 'archive_verification.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({key: value for key, value in report.items() if key != 'checks'}))


if __name__ == '__main__':
    main()
