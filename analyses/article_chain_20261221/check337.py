"""Rebuild the reduced R04-R06 inputs from pinned logs. Compare 42 at two scales.

The other implementation is data only. Do not execute it or use its labels
or decisions to build the event streams. An offline role is not a live input.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
from pathlib import Path
import json
import os
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import ownership108 as own
import capture334c as old
from capture337 import D, c, check, digest, cap

SOURCE = Path.home()/'Downloads'/'Telegram Desktop'
CLAUDE = c.OLD.parent/'m94'/'ABL'
FROZEN = D.parent/'series334'
own.ARCHIVES['r04'] = ('article2_r04_20261031T181813Z.tar.gz',
                       '971aefe14217a805054d9da91f5bd58f9e1b6677a89292cd5a7c2098ec41fe45',72)


def rebuild(raw,reduced,t):
    events = own.direct(raw)
    links = own.compatibility(events,raw['clients'])
    dates = [v['time_s'] for v in raw['truth']]
    t['records']+=1
    t['full']+=int(len({row[6] for row in reduced['rows']})==6)
    check(raw['run_id']==reduced['id'] and raw.get('split')==reduced['split'])
    seq = []
    skipped=0
    for i,e in sorted(events.items(),key=lambda x:(x[1]['received_s'],x[0])):
        at = e['received_s']
        if at>=raw['observation_end_s']:
            continue
        actor,when = links[i]
        if actor not in own.ACTORS:
            skipped+=1
            continue
        t['later_role']+=int(when is not None and when>at)
        index = bisect_right(dates,at)-1
        check(actor=='legit' or index>=0)
        q = raw['truth'][index]['state'] if actor=='agent' else 0
        seq.append([e['target'],e['method'],None,e['path'],e['status'],actor,q,at])
    check(reduced['miss']==skipped and seq==[x[:2]+[None]+x[3:] for x in reduced['rows']])
    t.update(included=len(seq),skipped=skipped)
    return seq


def compare(seq, fac, scale, name, t):
    num,den = scale
    bins = [[0,0,0] for _ in range(6)]
    for actor in own.ACTORS:
        rows = [r for r in seq if r[5]==actor]
        prev = 0
        m = fac()
        for row,(ev,sub,g,r) in zip(rows,old.old_events(rows),strict=True):
            tick = max(prev+100,round(row[7]*1e9)+1)
            at = tick*num//den
            _,q,receipts,_,_,batch = ev
            if prev:
                stamp = min(at-1,prev*num//den+1)
                receipts = (receipts[0]._replace(stamp=stamp),)
                batch = (batch[0]._replace(returned=stamp,received=stamp),)
            prev = tick
            a = m.issue((at,q,receipts,None,None,batch),subtype=sub)
            check(1<=a<=63 and m.finish(q.token,authorizations=g,ordinary=r) and not m.disabled)
            label = row[6]
            bins[label][0 if a==1<<label else 2 if a&(1<<label) else 1]+=1
    valid = [int(5*y>=4*sum(row) and 20*z<=sum(row)) if sum(row) else None
             for row in bins for y,z,_ in [row]]
    passed = all(q for q in valid if q is not None)
    full = None not in valid
    t.update(passed=passed,full_passed=passed and full,
             test_passed=passed and full and name in ('test','held_out_test'),
             test=full and name in ('test','held_out_test'))
    return [passed,*map(sum,zip(*bins)),valid]


def one(path):
    name = Path(path).stem
    records = own.runs(SOURCE,name)
    prior = json.loads(zlib.decompress((c.OLD/path).read_bytes()))
    fac = old.models(FROZEN)
    stats = defaultdict(Counter)
    expected = defaultdict(dict)
    for p in sorted(CLAUDE.glob(f'pace_{name}_*of*.json')):
        for k,r in json.loads(p.read_bytes()).items():
            check(not set(expected[k]).intersection(r))
            expected[k].update(r)
    for raw,rec in zip(records,prior,strict=True):
        seq = rebuild(raw,rec,stats['source'])
        index = str(rec['split'])+'|'+rec['id']
        for scale in ((5,4),(2,1)):
            for mode,key in (('all','329'),('none','329 без длительностей')):
                label = mode+'_'+str(scale[0])+'_'+str(scale[1])
                t = stats[label]
                v = compare(seq,fac['physical/'+mode],scale,rec['split'],t)
                t.update(correct=v[1],excluded=v[2],unknown=v[3])
                other = expected[f'{key}|{scale[0]}/{scale[1]}'][index]
                t['differences']+=int(other!=v)
    check(len(records)==len(prior))
    return name,stats


def main():
    os.environ.update(TEMP=str(D),TMP=str(D),TMPDIR=str(D))
    seal = json.loads((HERE/'seal334c.json').read_bytes())
    check(old.pins(FROZEN,c.OLD)==seal['code'])
    with ProcessPoolExecutor(max_workers=3) as pool:
        report = dict(pool.map(one,old.ZIPS))
    joined = defaultdict(Counter)
    for sub in report.values():
        for k,t in sub.items():
            joined[k].update(t)
    report['total'] = joined
    report['sources'] = {name:data[1] for name,data in own.ARCHIVES.items()}
    report['collector'] = digest(Path(own.__file__))
    report['comparison'] = {p.name:sha256(p.read_bytes()).hexdigest()
                            for p in sorted(CLAUDE.glob('pace_r0*of*.json')) if 'r08' not in p.name}
    print(json.dumps(joined))
    target = HERE/'check337.json'
    if sys.argv[1:]==['--write']:
        with target.open('x',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(report,indent=2,sort_keys=True)+'\n')
    check(report==json.loads(target.read_bytes()))


if __name__=='__main__':
    main()
