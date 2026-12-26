"""Freeze direction and interval estimates without access to phase references."""
from hashlib import sha256
from pathlib import Path
import base64
import sys
import zlib

import predict192 as archives
import score194b as projected
import score184c as original
from predict194 import LAB, HERE, c, check, digest, save, pack
from phase_request_change import ChangeObserver, RULES, WIDTH

PARTS = ('r08b', 'test', 'r06')


def pins():
    paths = (Path(__file__), HERE/'PLAN195.md', HERE/'predict192.py', HERE/'score194b.py',
             LAB/'phase_request_change.py', HERE/'observe195.py')
    for name, pin in (('sealed194b', projected.SEAL), ('sealed184c', original.SEAL)):
        check(digest(HERE/(name+'.json')) == pin)
    check(c.read('sealed194b')['pins'] == projected.p.pins())
    check(c.read('sealed184c')['pins'] == original.cap.pins())
    return {f.name:digest(f) for f in paths} | dict(choices=projected.SEAL, earlier=original.SEAL)


def masks(records, entries, part, index):
    for mode in c.MODES:
        key = f'{part}/{mode}/{index}'
        previous = c.recover(entries.pop(key), 3)[2]
        if part != 'r08b':
            yield mode, 'explicit', previous
            continue
        entry = records.pop(f'{mode}/{index}')
        yes, bad = (zlib.decompress(base64.b64decode(v, validate=True))
                    for v in entry['columns'][:2])
        check(len(yes) == len(bad) == len(previous))
        yield mode, 'answer', yes
        if mode != 'clean':
            yield mode, 'inverted', bad
            yield mode, 'absent', bytes(a|b for a,b in zip(yes, bad, strict=True))
        else:
            check(tuple(yes) == previous == tuple(bad))


def replay(groups, values, *, rename=False):
    observer = ChangeObserver()
    answers = [None]*len(values)
    for tick, items in groups:
        if rename:
            items = c.rename(items)
        names = tuple(x.query[:2] for _,x,_ in items)
        out = observer.begin(tick, names, bytes(values[i] for i,_,_ in items), complete=True)
        for (i,_,_), result in zip(items, out, strict=True):
            check(answers[i] is None and result.raw == values[i])
            answers[i] = result
        check(observer.close(tuple(link for _,_,link in items), verified=True))
    check(observer.valid and None not in answers)
    return answers


def seal(groups, answers):
    # Include every negative, direction, time extent, repeat flag and proposed phase.
    slots = [tick for tick, batch in groups for _ in batch]
    check([i for _,batch in groups for i,_,_ in batch] == list(range(len(answers))))
    return [len(answers), sha256(pack((slots, answers))).hexdigest()]


def samples(folder, root):
    records = c.read('sealed194b')['records']
    entries = archives.parent(root)
    for part in PARTS:
        for i, rec in enumerate(archives.series(folder, root, part)):
            rows = (archives.m.incoming(rec) if part == 'r08b'
                    else archives.historical_inputs(rec))
            groups = c.r.batches(rows)
            check(len({t for t,_ in groups}) == len(groups))
            for mode, name, values in masks(records, entries, part, i):
                check(len(values) == len(rows))
                yield part, i, mode, name, groups, values, rec
    check(not entries and not records)


def freeze(folder, root):
    version = pins()
    seals = {}
    for part,i,mode,name,groups,values,_ in samples(folder,root):
        answers = replay(groups, values)
        if part == 'r08b':
            check(replay(groups, values, rename=True) == answers)
        seals[f'{part}/{mode}/{name}/{i}'] = seal(groups, answers)
    check(version == pins() and len(seals) == 12*7+3*(36+216))
    return dict(pins=version, rules=RULES, width=WIDTH, seals=seals)


if __name__ == '__main__':
    save('sealed195', freeze(*map(Path,sys.argv[1:3])), sys.argv[3:])
