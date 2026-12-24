"""Run the whole check again from git and the branch score8, saving every output under runs/. Synthetic.

Run: python -I -B run_all.py REPO SCORE8_PATH
    REPO: clone of the repository (read only); SCORE8_PATH: score8.py of the branch (its SHA-256 is recorded).
Writes src/ (private copy, pinned score8), runs/*.json and runs/inner/, runs/tail/, then AGGREGATES.json through
make_aggregates.py (which reads runs/*.json only). src/ and runs/ must not exist.
"""
import hashlib
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PY = sys.executable
repo, score8 = sys.argv[1], sys.argv[2]
src, runs = HERE / 'src', HERE / 'runs'
runs.mkdir()


def run(*args, timeout=1800):
    t = time.perf_counter()
    r = subprocess.run([PY, '-I', '-B', *map(str, args)], capture_output=True, timeout=timeout, cwd=HERE)
    return r, round(time.perf_counter() - t, 3)


r, _ = run(HERE / 'build_copy.py', repo, src)
assert r.returncode == 0, r.stdout.decode()[-2000:] + r.stderr.decode()[-2000:]
shutil.copyfile(src / 'copy_manifest.json', runs / 'copy.json')
r, _ = run(HERE / 'step1.py', src, runs / 'step1.json')
assert r.returncode == 0, r.stderr.decode()[-2000:]
for variant in ('inner', 'tail'):
    r, wall = run(HERE / 'harness.py', src, score8, runs / variant, variant)
    assert r.returncode == 0, r.stderr.decode()[-3000:]
    shutil.copyfile(runs / variant / 'harness_result.json', runs / ('harness_%s.json' % variant))
r, wall = run(HERE / 'test_harness.py', '-v')
tail = r.stderr.decode(errors='replace').strip().splitlines()
ran = next((x for x in tail if x.startswith('Ran ')), '')
(runs / 'test_harness.json').write_bytes((json.dumps(dict(
    command='python -I -B test_harness.py -v', rc=r.returncode, wall_s=wall, ran=int(ran.split()[1]) if ran else None,
    result=tail[-1] if tail else '', tests=[x for x in tail if ' ... ' in x]), indent=1, sort_keys=True) + '\n').encode())
own = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
       for p in sorted(HERE.glob('*.py')) + sorted((HERE / 'stub').glob('*.py'))}
(runs / 'code.json').write_bytes((json.dumps(dict(python=sys.version.split()[0], sha256=own, repo='<repository>',
                                                  score8_branch_path=Path(score8).name), indent=1, sort_keys=True)
                                  + '\n').encode())
r, _ = run(HERE / 'make_aggregates.py')
assert r.returncode == 0, r.stderr.decode()[-2000:]
print(r.stdout.decode())
