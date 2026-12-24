"""Own check of manifest87.json: per-file SHA-256 (CRLF->LF), CR presence, manifest digest, import closure."""
import ast, hashlib, json, sys
from pathlib import Path

root = Path(sys.argv[1])          # copy of the tree at 13dc0c2
man = Path(sys.argv[2])           # manifest87.json from 02772090
raw = man.read_bytes()
out = {'manifest_sha256_lf': hashlib.sha256(raw.replace(b'\r\n', b'\n')).hexdigest(),
       'manifest_has_cr': b'\r' in raw}
m = json.loads(raw)
rows = []
for f, h in sorted(m['files'].items()):
    b = (root / f).read_bytes()
    rows.append(dict(file=f, match=hashlib.sha256(b.replace(b'\r\n', b'\n')).hexdigest() == h, cr=b'\r' in b))
out['files'] = len(rows)
out['matched'] = sum(r['match'] for r in rows)
out['with_cr'] = [r['file'] for r in rows if r['cr']]
out['mismatched'] = [r['file'] for r in rows if not r['match']]
# static import closure from the entry points, resolved inside LAB (as sys.path inserts do)
LAB = root / 'experiments/article2-attack-state-lab-v02'
HERE = root / 'analyses/article_chain_20261221'
def resolve(name, base):
    parts = name.split('.')
    for d in (base, LAB, HERE):
        p = d.joinpath(*parts)
        for c in (p.with_suffix('.py'), p / '__init__.py'):
            if c.exists():
                return c
    return None
entries = [LAB/'phase_replay/blind_windows.py', LAB/'phase_replay/blind_review.py',
           LAB/'phase_replay/blind_timing.py', HERE/'group_check87.py', HERE/'verify_manifest87.py']
seen, todo = set(), list(entries)
while todo:
    p = todo.pop()
    if p in seen: continue
    seen.add(p)
    for node in ast.walk(ast.parse(p.read_text(encoding='utf-8'))):
        names = []
        if isinstance(node, ast.Import): names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names = [node.module] + [node.module + '.' + a.name for a in node.names]
        for n in names:
            r = resolve(n, p.parent)
            if r and r not in seen: todo.append(r)
closure = sorted(q.relative_to(root).as_posix() for q in seen)
out['import_closure'] = closure
out['closure_not_in_manifest'] = [c for c in closure if c not in m['files']]
out['manifest_py_not_in_closure'] = [f for f in m['files'] if f.endswith('.py') and f not in closure]
out['revision'] = m['revision']
print(json.dumps(out, indent=1, ensure_ascii=False))
