"""Audit pace decisions against an independent reconstruction of past spans."""
from base64 import b64decode
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

import score229 as base
from score229 import HERE, a, check, c, t
import live229c as live

LOCK = 'e35181b6dca74a9eab94b29d8a946b376858b2e89f3ce9fe0c538f13467ac237'
LIMITS = (0,1985111060,1704883532,1809321940,1853135059)
FACTORS = dict(fixed=(2,2),double=(4,4),half=(1,1),
               current_double=(4,2),current_half=(1,2))


def load():
    src = HERE/'records229c.zb64'
    check(a.c.digest(src)==LOCK)
    doc = json.loads(zlib.decompress(b64decode(src.read_bytes().strip(),validate=True)))
    check(doc['pins']==live.pins())
    check(doc['compressed']=={str(n):len(zlib.compress(live.PAYLOAD[:n])) for n in live.SIZES})
    # The auditor of 229 calls the expanding arm boundary.
    doc['records'] = {k.replace('/pace','/boundary'):v for k,v in doc['records'].items()}
    return base.verify(doc)


def span(history,verb,now):
    if not history or not verb or now-history[-1][1]>250000000:
        return 0,0
    k = len(history)
    while k and history[k-1][0]==verb:
        k -= 1
    age = now-history[k][1] if k<len(history) else 0
    start = k
    while start and history[start-1][0]==history[k-1][0]:
        start -= 1
    return age,history[k-1][1]-history[start][1] if k-start>=4 else 0


def expanded(bit,age,prev,method,xy):
    if bit not in (2,4,8,16):
        return bit
    q = bit.bit_length()-1
    elapsed,reference = age*xy[0],prev*xy[1]
    absolute = elapsed>=2*LIMITS[q]
    relative = prev>0 and elapsed*10>=reference*9
    if method=='absolute':
        ok = absolute
    elif method=='relative':
        ok = relative
    else:
        check(method=='mixed')
        ok = relative or (not prev and q==1 and absolute)
    return bit | 1 | (bit<<1) if ok else bit


def cases(root,doc):
    _,jobs = c.s.verified()
    for i,rec in enumerate(live.f.m.source(root)):
        for mode in t.frozen.MODES:
            key = f'{i}/{mode}'
            groups = live.original.batches(rec,i,mode,jobs['jobs'][key])
            first = key+'/0/4096/'
            old = doc['records'][first+'dispatch'][0]
            new = doc['records'][first+'boundary'][0]
            tracks = [[],[]]
            position = 0
            refs = t.prior.reference(rec)
            for (at,qs,_,_,_),x,y in zip(groups,old,new,strict=True):
                # With any missing receipt the dispatch shortcut is unavailable.
                # This trial conservatively discards both time scales in that case.
                if any(q.claim is None or q.endpoint is None for q in qs):
                    check(x[1]==y[1])
                    for initial in x[1]:
                        yield mode,refs[position],initial[0],0,0
                        position += 1
                    tracks = [[],[]]
                    continue
                counts = x[0].copy()
                assigned = []
                for item in qs:
                    check(item.claim is not None and item.endpoint is not None)
                    k = live.JOBS.index(item.claim) if item.claim==item.endpoint else None
                    assigned.append(k)
                    if k is not None:
                        counts[k] -= 1
                check(min(counts)==0 and sum(counts)==assigned.count(None))
                resolved = [k if k is not None else int(counts[1]>0) for k in assigned]
                methods = [set(),set()]
                for q,k in zip(qs,resolved,strict=True):
                    methods[k].add(q.method)
                single = [next(iter(row)) if len(row)==1 else None for row in methods]
                for k,initial,actual in zip(resolved,x[1],y[1],strict=True):
                    age,prev = span(tracks[k],single[k],at)
                    check(expanded(initial[0],age,prev,'mixed',(2,2))==actual[0])
                    yield mode,refs[position],initial[0],age,prev
                    position += 1
                for k in (0,1):
                    h = tracks[k]
                    if not methods[k]:
                        continue
                    if not single[k] or h and at-h[-1][1]>250000000:
                        h.clear()
                    if single[k]:
                        h.append((single[k],at))
            check(len(refs)==position)


def score(root):
    doc = load()
    grades = base.grade(root,doc)
    by_case = defaultdict(lambda:defaultdict(Counter))
    for mode,ref,b,age,prev in cases(root,doc):
        q = ref[3]
        for rule in ('absolute','relative','mixed'):
            for test,xy in FACTORS.items():
                answer = expanded(b,age,prev,rule,xy)
                details = by_case[f'{mode}/{rule}/{test}']
                right = answer==1<<q
                excluded = not answer & (1<<q)
                for name in ('all',f'q{q}','tied' if ref[5] else 'interior'):
                    details[name].update(n=1,correct=int(right),excluded=int(excluded),
                        recovered=int(not excluded and not b&(1<<q)),
                        lost=int(not right and b==1<<q),changed=int(answer!=b))
    for k,data in by_case.items():
        check(data['all']['n']==6088)
        mode,rule,test = k.split('/')
        if rule=='relative' and test in ('half','double'):
            check(all(v==by_case[f'{mode}/relative/fixed'][k] for k,v in data.items()))
        if rule=='mixed' and test=='fixed':
            ref = grades['stats'][f'{mode}/0/4096/boundary/common']
            for name in ['all',*(f'q{q}' for q in range(6))]:
                for field in ('n','excluded','correct'):
                    check(data[name][field]==ref[name][field])
        data['pass_before_time'] = [q for q in range(6)
                    if base.prior.prev.passed(data[f'q{q}'],'correct')]
    for section in ('stats','runs','choice_ns'):
        grades[section] = {k.replace('/boundary','/pace'):v for k,v in grades[section].items()}
    grades.update(records=LOCK,grader=grades['script'],script=a.c.digest(Path(__file__)),
                  sensitivity=by_case)
    return grades


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = score(Path(sys.argv[1]))
    print(c.verify_or_write(HERE/'score229c.json',result,len(sys.argv)==3))
