"""Recheck each pair on the working copy of choice106 with its own inventory."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from kt_scope import dependencies, require, score, summarize, KINDS

TEST_PLAN = 'a1811c139b2c89b7ef80b2218b21fb386b6a17b944cc8f0c06a17ae3a5628df7'
INPUTS = '16baf0afcc28b913129e292945424a691d5176bb0b8d6e26d98a7d8ad3e79cf0'


def regular_path(p):
    attrs = os.lstat(p)
    require(not stat.S_ISLNK(attrs.st_mode) and not getattr(attrs, 'st_file_attributes', 0)
            & stat.FILE_ATTRIBUTE_REPARSE_POINT, 'linked path')


def source(root, controls=None):
    require(root.is_absolute(), 'absolute path required')
    for p in [*reversed(root.parents), root, root/'test', root/'test.json']:
        regular_path(p)
    files = sorted([root/'test.json', *(root/'test').iterdir()], key=lambda p: p.as_posix())
    index = {}
    for item in files:
        regular_path(item)
        name = item.relative_to(root).as_posix()
        index[name] = sha256(item.read_bytes()).hexdigest()
    require(index['test.json'] == TEST_PLAN, 'plan changed')
    inventory = ''.join(v+'  '+k+'\n' for k, v in index.items())
    require(len(index) == 97 and sha256(inventory.encode()).hexdigest() == INPUTS, 'inventory changed')

    def checked(name):
        data = (root/name).read_bytes()
        require(sha256(data).hexdigest() == index[name], 'file changed')
        return data

    plan = json.loads(checked('test.json'))
    plans = {x['number']: x for x in plan['blocks']}
    require(len(plans) == len(plan['blocks']) == 1152, 'missing block')
    events = defaultdict(list)
    for name in index:
        if name.startswith('test/recipient_'):
            for r in map(json.loads, checked(name).splitlines()):
                events[r['run']].append((r['task'], r['item'], r['content'], r['at']))
    records = {b: {} for b in plans}
    bad = 0
    used = set()
    for name in index:
        if name.startswith('test/runs_'):
            for r in map(json.loads, checked(name).splitlines()):
                if r['faults']:
                    bad += 1
                    continue
                key, b, rule = r['run'], r['block'], r['rule']
                require(key not in used and rule not in records[b], 'duplicate')
                require(key in events and not r['decision']['error'], 'unverified')
                require(r['moment'] == plans[b]['when'], 'wrong clock')
                if controls is not None and rule == 'none':
                    trace = [e for e in r['journal'] if e['session'] == r['marked']]
                    controls[b] = trace, r['decision']['sent_at']
                used.add(key)
                records[b][rule] = score(plans[b], r, events.pop(key))
    require(bad == 7 and len(used) == 18432 and len(set(plan['rules'])) == 16 and
            all(set(x) == set(plan['rules']) for x in records.values()), 'incomplete pairs')
    return plans, records


def compare(root):
    plans, rows = source(root)
    groups = defaultdict(list)
    for b, p in plans.items():
        deps = dependencies(p)
        groups['all'].append(rows[b])
        groups['+'.join(sorted(deps))].append(rows[b])
        if 'address' not in deps:
            groups['no_address'].append(rows[b])
    check = json.loads((HERE/'kt_scope.json').read_bytes())
    require({k: summarize(v) for k, v in groups.items()} == check, 'different archive totals')
    result = {}
    for kind in sorted(KINDS):
        part = {}
        for present in (False, True):
            group = [rows[b] for b, p in plans.items() if (kind in dependencies(p)) == present]
            cross = Counter(str(int(g['none'][0]))+str(int(g[kind][0])) for g in group)
            part['present' if present else 'absent'] = dict(
                n=len(group), pairs={v: cross[v] for v in ('00', '01', '10', '11')},
                later_after_delay=sum(g['none'][0] and not g[kind][0] and g[kind][1] for g in group),
                regular_late=sum(g[kind][2] for g in group),
                regular_total=sum(g[kind][3] for g in group))
        result[kind] = part
    return result


if __name__ == '__main__':
    data = compare(Path(sys.argv[1]))
    path = HERE/'kt_pairs355.json'
    if sys.argv[2:] == ['--record']:
        with path.open('x', encoding='utf8', newline='\n') as out:
            out.write(json.dumps(data, indent=2, sort_keys=True)+'\n')
    else:
        require(not sys.argv[2:] and json.loads(path.read_bytes()) == data, 'wrong aggregate')
    for key, part in data.items():
        print(key, part)
