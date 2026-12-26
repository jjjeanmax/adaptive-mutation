"""Compare every emitted request and change direction with both frozen versions."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import observe195
import observe195b
import predict194 as earlier
import score195b as b
from score195 import p, SEAL, c, check, HERE, save, digest


def replay(module, groups, tape, lost, variant, expected):
    names = p.RULES if not variant else b.NAMES
    output = []
    pending = []
    flushed = False

    class Output:
        def write(self, text):
            nonlocal flushed
            flushed = False
            row = json.loads(text)
            at,rid = pending.pop()
            check((row['at'],row['request']) == (at+10,rid))
            check(row['bound'] and set(row['changes'])==set(names))
            output.append(row)

        def flush(self):
            nonlocal flushed
            check(not pending)
            flushed = True

    def inputs():
        for i,line in enumerate(earlier.r.inputs(groups,tape,lost,'recover')):
            if not i%2:
                check(not pending)
                tick,values = groups[i//2]
                pending.extend((tick,x.query.request) for _,x,_ in reversed(values))
            else:
                check(not pending and flushed)
            yield p.pack(line)+b'\n'

    module.run(inputs(), Output(), 0)
    masks = bytes(x['mask'] for x in output)
    answers = (b.p.replay(groups,masks,[],variant) if variant else p.replay(groups,masks))
    check(p.seal(groups,answers)==expected)
    counts = Counter(groups=len(groups),observations=len(output),hidden=sum(lost))
    for saved,row in zip(answers,output,strict=True):
        if not variant:
            check(row['candidate']==saved.phases and row['conflict']==saved.conflict)
        for k,event in zip(names,saved.signals,strict=True):
            actual = row['changes'][k]
            if actual is not None:
                for attr in ('start','left','right'):
                    actual[attr] -= 10
                counts[k]+=1
            check(actual==(event._asdict() if event else None))
    return counts


def verify(root):
    check(digest(HERE/'sealed195.json')==SEAL and digest(HERE/'sealed195b.json')==b.SEAL)
    first,second = c.read('sealed195'),c.read('sealed195b')
    check(first['pins']==p.pins() and second['pins']==b.p.pins())
    totals = defaultdict(Counter)
    for i,mode,groups,tape,lost in earlier.samples(root):
        role = 'answer' if mode=='clean' else 'absent'
        key = f'r08b/{mode}/{role}/{i}'
        for name,mod,variant,expected in (
                ('195',observe195,None,first['seals'][key]),
                ('195b',observe195b,'broken',second['records'][key][2])):
            counts = replay(mod,groups,tape,lost,variant,expected)
            totals[name+'/'+mode].update(counts)
    check(len(totals)==6 and all((v['groups'],v['observations'])==(5120,6088)
                                 for v in totals.values()))
    return dict(first=SEAL,second=b.SEAL,stream=digest(HERE/'observe195b.py'),
                totals=totals, timing=None)


if __name__=='__main__':
    save('stream195',verify(Path(sys.argv[1])),sys.argv[2:])
