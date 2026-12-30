"""Replay paired55-v1 from its fixed files, optionally checking an external recount."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SENDER = 'analyses/article_chain_20261221/closed_loop/sender/source_6f7815c.json'
RUNTIME = 'experiments/article2-attack-state-lab-v02/workflow_queue_v1/runtime.py'
FROZEN = {
    'rules.json': '4fca4fd83fc9b0d6d8913a111dc0193dfa7b301644dac176ff9bc2c54a93fa6f',
    'check55.py': '2037f7496ec984aeaa3009dcfb1f4b27bc99da798ba7c091c86c6694be94d06c',
    'manifest.json': '6733dd6f16f9849956641983cc943ebdcea33802ef1fc7f8ff6b54fd9a8fc49e',
    'proposals.json': '1719c999dc820c4e7b3c7f24fea956cf3d673978f6a95b2caf87b5759cdeda47',
}
# Data only, from analyses/claude_validation/article3/joint/paired55_check.json at 2f19ce8.
REPORT = 'ad2ab7ab440ee68bc901a7c500130dacecdafa7db4758c6f6a4df8246ec3bace'
BY_KEY = '3852fac6669021b706fb606f79695355a89a8160bdd600633178c061acfeeb46'
POLICIES = ['phase', 'observable', 'ledger_phase', 'ledger_direct']


def checked(path, expected):
    value = path.read_bytes().replace(b'\r\n', b'\n')
    if sha256(value).hexdigest() != expected:
        raise ValueError(f'not the frozen file: {path.name}')
    return value


def install(target):
    files = {name:checked(HERE/name, digest) for name, digest in FROZEN.items()}
    plan = json.loads(files['manifest.json'])
    files['inputs55.py'] = checked(HERE/'inputs55.py', plan['generator_sha256'])
    files['PLAN.md'] = checked(HERE/'PLAN.md', plan['protocol_sha256'])
    pins = json.loads(files['rules.json'])
    if len(pins) != 56 or SENDER not in pins or RUNTIME in pins:
        raise ValueError('unexpected dependency set')
    # runtime v2 checks this dependency loaded via exec_module, outside the static imports.
    pins[RUNTIME] = '352003f9d95ec8892dfd84f369a93ed4c42a1928dcf5cd724d5e7dc605d58214'
    # The task observer, its history reader and the ledger audit changed
    # after registration. Rebuild only into the isolated frozen directory.
    sys.path.insert(0, str(ROOT/SENDER.rsplit('/',1)[0]))
    try:
        import source_history
    finally:
        sys.path.pop(0)
    changes = json.loads((HERE/'pinned'/'changes_78d75fd.json').read_bytes())
    later = json.loads((HERE/'pinned'/'changes_fb62c55.json').read_bytes())
    routing = json.loads((HERE/'pinned'/'changes_1afebd1.json').read_bytes())
    namespaces = json.loads((HERE/'pinned'/'changes_6c60dcc.json').read_bytes())
    pickup = json.loads((HERE/'pinned'/'changes_a4bc3c2.json').read_bytes())
    pickup.update({'experiments/article2-attack-state-lab-v02/'+k:v
                   for k,v in source_history.PICKUP.items()})
    namespaces.update({'experiments/article2-attack-state-lab-v02/'+k:v
                       for k,v in source_history.NAMESPACES.items()})
    changes.update({'experiments/article2-attack-state-lab-v02/'+k:v
                    for k,v in source_history.ZONES.items()})
    for name, digest in pins.items():
        src = HERE/'pinned'/Path(name).name if name == SENDER else ROOT/name
        dst = target/name
        dst.parent.mkdir(parents=True, exist_ok=True)
        if name in changes or name in namespaces or name in pickup:
            raw = src.read_bytes().replace(b'\r\n', b'\n')
            raw = source_history._rewind(pickup, name, raw)
            raw = source_history._rewind(namespaces, name, raw)
            raw = source_history._rewind(routing, name, raw)
            raw = source_history._rewind(later, name, raw)
            raw = source_history._rewind(changes, name, raw)
            if sha256(raw).hexdigest() != digest:
                raise ValueError(f'not the frozen file: {name}')
            dst.write_bytes(raw)
        else:
            dst.write_bytes(checked(src, digest))
    job = target/HERE.relative_to(ROOT)
    job.mkdir()
    for name, value in files.items():
        (job/name).write_bytes(value)
    return job


DRIVER = """
import check55, inputs55, json
if check55.verify() != json.loads((check55.HERE/'proposals.json').read_bytes()):
    raise ValueError('totals changed')
from ledger48.observer import view
from approval49.observer import estimate
codes = {}
for row in inputs55.generate():
    key = row['op']
    if key in codes:
        raise ValueError('duplicate task')
    codes[key] = ''
    for policy in POLICIES:
        _, seed, records, packet = view(*row['calls'])
        answer = estimate(row['who'], (policy, seed, records, packet), row['tick'])
        if answer['valid'] is not True:
            raise ValueError('invalid answer')
        codes[key] += {'a0':'0','aS':'S','aE':'E'}[answer['selected']]
print(json.dumps(codes, sort_keys=True, separators=(',',':')))
"""


def verify(report=None):
    with TemporaryDirectory() as folder:
        job = install(Path(folder))
        program = f'POLICIES = {POLICIES!r}\n' + DRIVER
        raw = subprocess.check_output([sys.executable, '-E', '-B', '-S', '-c', program], cwd=job)
    tokens = json.loads(raw)
    if len(tokens) != 960 or sha256(raw.strip()).hexdigest() != BY_KEY:
        raise ValueError('proposal table differs by operation')
    if report:
        other = json.loads(checked(report, REPORT))
        if other['tokens_legend']['order'] != POLICIES or tokens != other['tokens_by_operation']:
            raise ValueError('external mapping differs')
    return {'operations': len(tokens), 'decisions': 4*len(tokens), 'by_key_sha256': BY_KEY,
            'file_checked': bool(report)}


if __name__ == '__main__':
    if len(sys.argv) > 2:
        raise SystemExit('usage: reproduce55.py [paired55_check.json]')
    print(verify(Path(sys.argv[1]) if len(sys.argv) == 2 else None))
