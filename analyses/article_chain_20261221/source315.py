"""Identify the clocks and compare only the functions used for call timing."""
import ast
import json
from pathlib import Path
import sys
import tarfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import clock132 as c
from clock315 import LAB


def bodies(raw):
    names = ('now', 'request', 'client', 'handler')
    out = {}
    for entry in ast.walk(ast.parse(raw)):
        if isinstance(entry, ast.FunctionDef) and entry.name in names:
            c.require(entry.name not in out, 'multiple definitions')
            out[entry.name] = ast.dump(entry)
    c.require(set(out) == set(names), 'missing function')
    return out


def identify(root):
    filename, expected = c.SCHEDULES['r06'][:2]
    path = root / filename
    c.require(c.digest(path) == expected, 'archive changed')
    with tarfile.open(path) as a:
        names = a.getnames()
        def get(suffix):
            key, = [k for k in names if k.endswith(suffix)]
            return a.extractfile(key).read()
        env = json.loads(get('/environment.json'))
        archive = bodies(get('/source_snapshot/testbed.py'))
    local = bodies((LAB/'testbed.py').read_bytes())
    return dict(archive_sha256=expected, system=env['platform'].split('-')[0],
                python=env['python'].split()[0], clock=env['clock'],
                same_ast={n: local[n] == v for n, v in archive.items()})


if __name__ == '__main__':
    data = identify(Path(sys.argv[1]))
    target = HERE/'source315.json'
    if target.exists():
        c.require(data == json.loads(target.read_bytes()), 'changed')
    else:
        with target.open('x', encoding='utf8', newline='\n') as f:
            print(json.dumps(data, sort_keys=True, indent=2), file=f)
    print(data)
