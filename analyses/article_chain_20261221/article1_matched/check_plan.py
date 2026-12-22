"""Verify the frozen article 1 plan even after a CRLF checkout. No network calls."""
import csv
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[2] / 'experiments' / 'adaptive-mtd-lab-v01'
PINS = {
    'ARTICLE1_FINAL_PROTOCOL.json': '5e5bdad997762d5d52ceb054f56f9a2c280d4aca2187ce7e26ace73d031427e1',
    'article1_final_plan.py': '0b763cb4cbf501e5249dd6e0ad947abe771b58926f437bbfca00739681162d81',
    'test_article1_final_plan.py': 'e1543a3d048886ab91bb1c9432901367db6f1f25b1126d102034800af2733d71',
}
PLAN = 'ba9bc9181b681ee03763052e89003fc9dfe22b78bb6f28b34515aadc20f89f35'


def canonical(raw, pinned):
    data = raw.replace(b'\r\n', b'\n')
    if sha256(data).hexdigest() != pinned:
        raise ValueError('not the frozen LF source')
    return data


def verify():
    with tempfile.TemporaryDirectory(dir=HERE) as name:
        target = Path(name)
        for file, pin in PINS.items():
            (target / file).write_bytes(canonical((LAB / file).read_bytes(), pin))
        python = [sys.executable, '-E', '-B', '-S']
        subprocess.run(python + ['-m', 'unittest', 'test_article1_final_plan'], cwd=target, check=True)
        summary = json.loads(subprocess.check_output(
            python + ['article1_final_plan.py', '--output', 'generated'], cwd=target))
        raw = (target / 'generated' / 'plan.json').read_bytes()
        if sha256(raw).hexdigest() != PLAN or summary['new_network_experiments_started'] is not False:
            raise ValueError('unexpected plan')
        planned = {r['run_id'] for r in json.loads(raw)}
    with (LAB / 'results' / 'run_manifest.csv').open(encoding='utf-8', newline='') as f:
        rows = list(csv.DictReader(f))
    recorded = {r['run_id'] for r in rows}
    return dict(planned=len(planned), manifest_rows=len(rows), manifest_ids=len(recorded),
                matched=len(planned & recorded), plan_sha256=PLAN)


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
