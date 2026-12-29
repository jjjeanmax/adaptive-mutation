"""Separate changes to distinct recorded calls from repeated observation modes."""
from base64 import b64decode
from collections import Counter
import json
from hashlib import sha256
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture322 as baseline
from score294 import metadata
from capture322 import check

PIN = 'cd7fc8b4e154849b2dd0a873dbf046395ab9ec21c24a76bf9393b6534040bb6c'


def raw(item):
    size, stamp, blob = item
    result = zlib.decompress(b64decode(blob, validate=True))
    check(len(result)==size and sha256(result).hexdigest()==stamp)
    return result


def run(root):
    path = HERE/'forecasts326c.json'
    check(baseline.digest(path) == PIN)
    doc = json.loads(path.read_bytes())
    summary = json.loads((HERE/'scores326c.json').read_bytes())
    check(summary['forecasts'] == PIN)
    originals = json.loads(baseline.DEST.read_bytes())['records']
    counts = Counter()
    changes = Counter()
    hist = Counter()
    groups = Counter()
    for i, (windows, edges, _, views) in enumerate(metadata(root)):
        for mode in baseline.MODES:
            key = f'{i}/{mode}'
            mask = raw(doc['records'].pop(key))
            prior = raw(originals.pop(key))[::2]
            check(mask[::5] == prior and len(mask)==len(windows)*5)
            for view in ('primary','ordered'):
                labels = views[view]
                for arm, col in enumerate(('base','complete')):
                    copy = mask[arm::5]
                    for j, phase in enumerate(labels):
                        truth = 1 << phase
                        g = view, col, phase
                        groups[g,'n'] += 1
                        groups[g,'correct'] += copy[j] == truth
                        groups[g,'excluded'] += copy[j] & truth == 0
                        if arm and prior[j] != copy[j]:
                            check(not (truth & prior[j]) or bool(truth & copy[j]))
                            if view == 'primary':
                                changes[i,j] += 1
                                hist[prior[j],copy[j],phase,windows[j][0]<windows[j][1]] += 1
                    for phase, x, y, _ in edges:
                        if phase == 3:
                            counts[view,col,'n'] += 1
                            counts[view,col,'correct'] += copy[x] == 1 and copy[y] == 8
    check(not originals and not doc['records'])
    for (group, field), value in groups.items():
        view, col, phase = group
        check(summary['archive'][view+'/'+col]['by_phase'][phase][field] == value)
    for (view, col, field), value in counts.items():
        check(summary['archive'][view+'/'+col]['pairs'][field] == value)
    print('Distinct changed calls',len(changes),'multiplicity',dict(Counter(changes.values())))
    print('From, to, phase, positive interval',dict(hist))
    check(hist == {(4,21,0,False):45} and len(changes)==1)


if __name__ == '__main__':
    check(len(sys.argv)==2)
    run(Path(sys.argv[1]))
