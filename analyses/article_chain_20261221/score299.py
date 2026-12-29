"""Score sealed predictions, measuring coverage and ambiguity separately."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import controls299
import capture299 as c
from capture299 import cap, check, HERE, d, NAMES
from score294 import metadata

OUT = HERE/'scores299.json'
PIN = '5b323bc17729436f7ac136e0bb3a692ed689df093f8e09091ebaed67a3c99a80'


def ceiling(pairs):
    """Exact max number of complete q0/q3 pairs for any map on these inputs."""
    check(len(pairs)==3)
    keys = sorted(set(k for row in pairs for k in row))
    bits = [(1<<keys.index(x),1<<keys.index(y)) for x,y in pairs]
    return max(sum(not a & assignment and bool(b & assignment) for a,b in bits)
               for assignment in range(1<<len(keys)))


def record(t, q, base, current, positive):
    bit = 1 << q
    ok = current == bit
    t['n'] += 1
    t['correct'] += ok
    t['excluded'] += not current & bit
    t['wrong'] += current.bit_count() == 1 and not ok
    t['positive_correct'] += ok and positive
    if current != base:
        t['changed'] += 1
        t['new_exclusions'] += bool(base & bit) and not current & bit
        t['lost'] += base == bit
        t['gained'] += ok


def study(root):
    check(cap.a.c.digest(c.DEST)==PIN)
    data = json.loads(c.DEST.read_bytes())
    check(data['pins']==c.pins() and tuple(data['arms'])==NAMES)
    base = json.loads(cap.DEST.read_bytes())
    recs = list(metadata(root))
    result, totals, phase = {}, defaultdict(Counter), {}
    support, limits = defaultdict(Counter), {}
    for mode in cap.MODES:
        seqs = []
        edges = defaultdict(list)
        for i,(refs,pairs,first,labels) in enumerate(recs):
            key = f'{i}/{mode}'
            entries = list(c.unpack(data['archive'].pop(key),data['book']))
            other = cap.unpack(base['archive'].pop(key))
            for (row,lengths,keys),earlier in zip(entries,other,strict=True):
                check(row[0]==earlier[0])
                for name,length,pat in zip(c.s.VIEWS,lengths,keys,strict=True):
                    t = support[name]
                    t['n'] += 1
                    t['unavailable'] += length < 0
                    t['full'] += length == len(pat)//2
                    t['context'] += len(pat)>1
                    t['context_full'] += len(pat)>1 and length == len(pat)//2
                    t['full_two'] += len(pat)>3 and length == len(pat)//2
            seqs.append([row for row,_,_ in entries])
            for q,x,y,_ in pairs:
                if q==3:
                    for j,v in enumerate(c.s.VIEWS):
                        edges[v].append((entries[x][2][j],entries[y][2][j]))
        limits[mode] = {k:ceiling(v) for k,v in edges.items()}
        for view in d.PROTOCOL.VIEWS:
            table = defaultdict(Counter)
            for (refs,pairs,first,labels),seq in zip(recs,seqs,strict=True):
                groups = [[Counter() for q in range(6)] for name in NAMES]
                for row,q,ref in zip(seq,labels[view],refs,strict=True):
                    for six,v in zip(groups,row,strict=True):
                        record(six[q],q,row[0],v,ref[0]<ref[1])
                for k,name in enumerate(NAMES):
                    six = groups[k]
                    if all(t['n'] for t in six):
                        table[name].update(full=1,passed=cap.prior.passes(six))
                    tag = name+'/'+view
                    if tag not in phase:
                        phase[tag] = [Counter() for q in range(6)]
                    for t,z in zip(six,phase[tag],strict=True):
                        table[name].update(t)
                        z.update(t)
                    for q,x,y,_ in pairs:
                        if q==3:
                            ok = seq[x][k]==1 and seq[y][k]==8
                            positive = all(refs[j][0]<refs[j][1] for j in (x,y))
                            table[name].update(pairs03=1,correct03=int(ok),
                                               possible03=int(ok and positive))
            for name in NAMES:
                totals[name+'/'+view].update(table[name])
            result[mode+'/'+view] = table
    check(not base['archive'] and not data['archive'])
    for t in totals.values():
        check(t['n']==298312 and t['full']==196 and t['pairs03']==147)
    controls = controls299.compute(json.loads(c.MODEL.read_bytes())['tables'])
    return dict(control=controls,totals=totals,phase=phase,conditions=result,
                support=support,limits=limits,forecast=PIN,delivery=None,
                scripts={p.name:cap.a.c.digest(p) for p in (Path(__file__),Path(controls299.__file__))})


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    doc = study(Path(sys.argv[1]))
    print(cap.verify_or_write(OUT,doc,len(sys.argv)==3))
    for k,t in doc['totals'].items():
        if k.endswith('/primary'):
            print(k,*(t[v] for v in ('correct','excluded','new_exclusions','lost','passed','correct03')))
