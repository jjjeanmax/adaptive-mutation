"""Build the private copy of the files live92.py and test_live92.py need at commit 1009228, from git.

Run: python -I -B build_copy.py REPO OUT_DIR

REPO is the path of a clone of the repository (read only: only `git show` and `git ls-tree` are called).
OUT_DIR must not exist. Writes:
    OUT_DIR/copy1009228/...            the needed files, bytes exactly as stored in git at 1009228
    OUT_DIR/score8_f49b009/score8.py   the pinned score8.py of f49b009 (the one test_live92.py checks)
    OUT_DIR/copy_manifest.json         every file with its SHA-256, the reason it is needed and the manifest check

Needed set = the 35 files of manifest87.json (live92.verify reads all of them) + the four analysis files
(live92.py, test_live92.py, manifest87.json, LIVE92.md) + the import closure of live92.py, test_live92.py and the two
helpers of this check (batch_helper.py, receipt_check.py), resolved with ast against the tree of 1009228
(lab directory experiments/article2-attack-state-lab-v02 with its package phase_replay, and the analysis directory).
Checks: SHA-256 of manifest87.json (CRLF -> LF, as live92.verify does) equals the PIN of live92.py; every manifest
file in the copy has the SHA-256 of the manifest; the pinned score8.py has the SHA-256 that test_live92.py requires.
Standard library only; git state is not changed. Synthetic check, not a measurement.
"""
import ast
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

COMMIT = '1009228'
SCORE8_COMMIT = 'f49b009'
ANALYSIS = 'analyses/article_chain_20261221'
LAB = 'experiments/article2-attack-state-lab-v02'
SCORE8_PATH = 'analyses/claude_validation/estimator/blind/score8/score8.py'
PIN = '166e1946014adf3f954ed8a945e6a046a5f76147bd3e80543157ed8d0041d488'
SCORE8_PIN = 'c15866a8147899b332c7a2622f018339b959031bf3e2cf576b9f3df768a429d6'
HERE = Path(__file__).resolve().parent
OWN_HELPERS = ['batch_helper.py', 'receipt_check.py']


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git(repo, *args):
    env = dict(os.environ, GIT_CONFIG_COUNT='1', GIT_CONFIG_KEY_0='safe.directory', GIT_CONFIG_VALUE_0='*',
               MSYS_NO_PATHCONV='1')
    r = subprocess.run(['git', '-C', str(repo), '-c', 'core.longpaths=true', *args], capture_output=True, env=env,
                       timeout=120)
    if r.returncode:
        raise SystemExit('git %s failed: %s' % (' '.join(args), r.stderr.decode(errors='replace')[-500:]))
    return r.stdout


def show(repo, rev, path):
    return git(repo, 'show', '%s:%s' % (rev, path))


def tree(repo, rev):
    return set(git(repo, 'ls-tree', '-r', '--name-only', rev).decode().splitlines())


def imports(source, path):
    """Module names imported by a Python file: (level, module, names) triples."""
    out = []
    for node in ast.walk(ast.parse(source, filename=path)):
        if isinstance(node, ast.Import):
            out.extend((0, a.name, []) for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            out.append((node.level, node.module or '', [a.name for a in node.names]))
    return out


def resolve(level, module, names, importer, files):
    """Paths in the tree of the commit that an import can load (lab dir, phase_replay, analysis dir)."""
    found = []
    if level:
        base = importer.rsplit('/', level)[0]
        cand = [base + '/' + module.replace('.', '/')] if module else [base]
    else:
        cand = [root + '/' + module.replace('.', '/') for root in (LAB, ANALYSIS)]
    for c in cand:
        for p in (c + '.py', c + '/__init__.py'):
            if p in files:
                found.append(p)
        for n in names:  # from package import module
            if c + '/' + n + '.py' in files:
                found.append(c + '/' + n + '.py')
    return found


def main(repo, out):
    repo, out = Path(repo), Path(out)
    out.mkdir(parents=True)
    files = tree(repo, COMMIT)
    manifest_raw = show(repo, COMMIT, ANALYSIS + '/manifest87.json')
    manifest_norm = manifest_raw.replace(b'\r\n', b'\n')
    assert sha(manifest_norm) == PIN, 'manifest87.json does not match the PIN of live92.py'
    manifest = json.loads(manifest_norm)
    need = {p: 'manifest87' for p in manifest['files']}
    for name in ('live92.py', 'test_live92.py', 'manifest87.json', 'LIVE92.md'):
        need.setdefault(ANALYSIS + '/' + name, 'analysis')
    # import closure
    queue = [ANALYSIS + '/live92.py', ANALYSIS + '/test_live92.py']
    sources = {p: show(repo, COMMIT, p) for p in queue}
    for helper in OWN_HELPERS:  # own helpers run from the copy's lab dir / analysis dir
        importer = (LAB if helper == 'batch_helper.py' else ANALYSIS) + '/' + helper
        for lvl, mod, names in imports((HERE / helper).read_bytes(), helper):
            for p in resolve(lvl, mod, names, importer, files):
                if p not in need:
                    need[p] = 'import:' + helper
                    queue.append(p)
    seen = set()
    while queue:
        p = queue.pop()
        if p in seen or not p.endswith('.py'):
            continue
        seen.add(p)
        src = sources.get(p) or show(repo, COMMIT, p)
        sources[p] = src
        for lvl, mod, names in imports(src, p):
            for q in resolve(lvl, mod, names, p, files):
                if q not in need:
                    need[q] = 'import:' + p.rsplit('/', 1)[-1]
                queue.append(q)
    copy = out / 'copy1009228'
    entries, bad = [], []
    for p in sorted(need):
        data = sources.get(p) or show(repo, COMMIT, p)
        dest = copy / p
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        expected = manifest['files'].get(p)
        ok = None if expected is None else sha(data.replace(b'\r\n', b'\n')) == expected
        if ok is False:
            bad.append(p)
        entries.append(dict(path=p, reason=need[p], sha256=sha(data), bytes=len(data),
                            in_manifest87=expected is not None, manifest87_match=ok))
    pinned = show(repo, SCORE8_COMMIT, SCORE8_PATH)
    (out / 'score8_f49b009').mkdir()
    (out / 'score8_f49b009' / 'score8.py').write_bytes(pinned)
    result = dict(version='live61-F-copy/1', repo_commit=git(repo, 'rev-parse', COMMIT).decode().strip(),
                  score8_commit=git(repo, 'rev-parse', SCORE8_COMMIT).decode().strip(),
                  manifest87_sha256_lf=sha(manifest_norm), manifest87_equals_pin=True,
                  manifest_revision=manifest['revision'], manifest_files=len(manifest['files']),
                  manifest_files_in_copy=sum(e['in_manifest87'] for e in entries),
                  manifest_mismatches=bad, files=len(entries),
                  outside_manifest=[e['path'] for e in entries if not e['in_manifest87']],
                  score8_f49b009_sha256=sha(pinned), score8_f49b009_equals_pin=sha(pinned) == SCORE8_PIN,
                  entries=entries)
    (out / 'copy_manifest.json').write_bytes((json.dumps(result, indent=1, sort_keys=True) + '\n').encode())
    print(json.dumps({k: v for k, v in result.items() if k != 'entries'}, indent=1, sort_keys=True))
    if bad or not result['score8_f49b009_equals_pin']:
        raise SystemExit(1)


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    main(*sys.argv[1:])
