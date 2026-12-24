"""Build the private copy of what live96.py and test_live96.py of commit 91126bb9 need, from git.

Run: python -I -B build_copy96.py REPO OUT_DIR

REPO is a clone of the repository (read only: only `git show`, `git ls-tree` and `git rev-parse` are called).
OUT_DIR must not exist. Writes OUT_DIR/copy91126bb9/... (bytes exactly as stored in git at 91126bb9) and
OUT_DIR/copy96_manifest.json (every file with its SHA-256 and the reason it is needed).

Needed set = live96.py, test_live96.py + their import closure (ast, against the tree of 91126bb9: analysis directory
analyses/article_chain_20261221 and lab directory experiments/article2-attack-state-lab-v02 with phase_replay)
+ the data files the code opens when the engine is built. The data files are found by running a probe in a
subprocess (python -I -B) with an audit hook: every `open` of a path under the copy that does not exist is
recorded, the file is taken from git and the probe is run again, until the probe builds live96.Stream() and
answers one synthetic row. Standard library only; git state is not changed. Synthetic check, not a measurement.
"""
import ast
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

COMMIT = '91126bb9'
ANALYSIS = 'analyses/article_chain_20261221'
LAB = 'experiments/article2-attack-state-lab-v02'
ROOTS = (ANALYSIS, LAB)

PROBE = r'''
import os, sys
root = os.path.normcase(os.path.abspath(sys.argv[1]))
missing = []
def hook(event, args):
    if event == 'open' and args and isinstance(args[0], (str, bytes, os.PathLike)):
        p = os.fsdecode(args[0])
        a = os.path.normcase(os.path.abspath(p))
        if a.startswith(root) and not os.path.exists(a):
            missing.append(os.path.relpath(os.path.abspath(p), sys.argv[1]).replace(os.sep, '/'))
sys.addaudithook(hook)
sys.path.insert(0, sys.argv[2])
ok = False
try:
    import live96
    eng = live96.Stream()
    r = eng.update(dict(session='probe00000000', task='probe00000001', tick=4, events=[],
                        sources=dict(http=True, flow=True, auth=True), final=True))
    ok = r['reason'] == 'no_followup'
except Exception as e:
    print('ERR', type(e).__name__, str(e)[:300], file=sys.stderr)
import json
print(json.dumps(dict(ok=ok, missing=sorted(set(missing)))))
'''


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git(repo, *args):
    env = dict(os.environ, GIT_CONFIG_COUNT='1', GIT_CONFIG_KEY_0='safe.directory', GIT_CONFIG_VALUE_0='*',
               MSYS_NO_PATHCONV='1')
    r = subprocess.run(['git', '-C', str(repo), '-c', 'core.longpaths=true', *args], capture_output=True, env=env,
                       timeout=300)
    if r.returncode:
        raise SystemExit('git %s failed: %s' % (' '.join(args), r.stderr.decode(errors='replace')[-500:]))
    return r.stdout


def imports(source, path):
    out = []
    for node in ast.walk(ast.parse(source, filename=path)):
        if isinstance(node, ast.Import):
            out.extend((0, a.name, []) for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            out.append((node.level, node.module or '', [a.name for a in node.names]))
    return out


def resolve(level, module, names, importer, files):
    found = []
    if level:
        base = importer.rsplit('/', level)[0]
        cand = [base + '/' + module.replace('.', '/')] if module else [base]
    else:
        cand = [root + '/' + module.replace('.', '/') for root in ROOTS]
    for c in cand:
        for p in (c + '.py', c + '/__init__.py'):
            if p in files:
                found.append(p)
        for n in names:
            if c + '/' + n + '.py' in files:
                found.append(c + '/' + n + '.py')
    return found


def main(repo, out):
    repo, out = Path(repo), Path(out)
    out.mkdir(parents=True)
    copy = out / 'copy91126bb9'
    files = set(git(repo, 'ls-tree', '-r', '--name-only', COMMIT).decode().splitlines())
    need, sources = {}, {}

    def put(p, reason):
        if p in need:
            return False
        data = git(repo, 'show', '%s:%s' % (COMMIT, p))
        sources[p] = data
        need[p] = reason
        dest = copy / p
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        return True

    queue = [ANALYSIS + '/live96.py', ANALYSIS + '/test_live96.py']
    for p in queue:
        put(p, 'entry')
    seen = set()
    while queue:
        p = queue.pop()
        if p in seen or not p.endswith('.py'):
            continue
        seen.add(p)
        for lvl, mod, names in imports(sources[p], p):
            for q in resolve(lvl, mod, names, p, files):
                put(q, 'import:' + p.rsplit('/', 1)[-1])
                queue.append(q)
    rounds = []
    for _ in range(40):
        r = subprocess.run([sys.executable, '-I', '-B', '-c', PROBE, str(copy), str(copy / ANALYSIS)],
                           capture_output=True, timeout=600, cwd=str(out))
        res = json.loads(r.stdout.decode().strip().splitlines()[-1])
        added = [m for m in res['missing'] if m in files and put(m, 'opened_by_probe')]
        # newly added Python files may import more
        for m in added:
            if m.endswith('.py'):
                for lvl, mod, names in imports(sources[m], m):
                    for q in resolve(lvl, mod, names, m, files):
                        put(q, 'import:' + m.rsplit('/', 1)[-1])
        rounds.append(dict(ok=res['ok'], missing=res['missing'], added=added,
                           stderr_tail=r.stderr.decode(errors='replace')[-300:]))
        if res['ok'] and not res['missing']:
            break
        if not added:
            break
    entries = [dict(path=p, reason=need[p], sha256=sha(sources[p]), bytes=len(sources[p])) for p in sorted(need)]
    result = dict(version='iso64-copy96/1', repo_commit=git(repo, 'rev-parse', COMMIT).decode().strip(),
                  files=len(entries), probe_ok=rounds[-1]['ok'], probe_rounds=rounds, entries=entries)
    (out / 'copy96_manifest.json').write_bytes((json.dumps(result, indent=1, sort_keys=True) + '\n').encode())
    print(json.dumps(dict(files=len(entries), probe_ok=result['probe_ok'], rounds=len(rounds),
                          last=rounds[-1]), indent=1))
    if not result['probe_ok']:
        raise SystemExit(1)


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    main(*sys.argv[1:])
