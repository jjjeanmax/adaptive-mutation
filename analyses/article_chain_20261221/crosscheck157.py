"""Aggregate-only independent recount of 256/clean with primary labels.

Use the same pinned source and score138.reference. Rebuild matched pairs in
FIFO order and compare sets of successful indices, without importing score157.
Usage: python -E -B crosscheck157.py ARCHIVE_ROOT
"""
from base64 import b64decode
from collections import defaultdict, deque
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

from measure138 import source
from score138 import reference


HERE = Path(__file__).resolve().parent
TIMES = '52278381cefb8c1be234ee1c7a6357829b428f54ae02e837b7642470e49b8875'
SEAL = 'ce1e321fc0313ee796bd46e841b337abc7fdfa1f82c431bc8051d0a2745c6476'
KEY = '256/clean/'
BUDGET = 250_000_000


def check(ok):
    if not ok:
        raise ValueError('inconsistent aggregate or source')


def pinned(name, expected):
    b = (HERE/name).read_bytes().replace(b'\r\n',b'\n')
    check(sha256(b).hexdigest()==expected)
    return json.loads(b)


def unpack(blob):
    return json.loads(zlib.decompress(b64decode(blob,validate=True)))


def recount(root):
    times = pinned('times157.json',TIMES)
    check(times['forecasts']==SEAL)
    frozen = pinned('sealed153.json',SEAL)
    labels, pairs, masks = defaultdict(set), defaultdict(list), {}
    runs = list(source(root))
    check(len(runs)==12)
    out = {'signal':defaultdict(set),'dispatch':defaultdict(set)}
    for run_no,run in enumerate(runs):
        refs = reference(run)
        _, observations = unpack(times['batches'][KEY+str(run_no)])
        predictions = unpack(frozen['cases'][f'r08b/clean/{run_no}']['masks'])
        waiting = defaultdict(deque)
        for ref, row, (left,right,link) in zip(refs,observations,predictions,strict=True):
            i = len(masks)
            masks[i] = 63 if link is None else [left,right][link]
            _,_,actor,q,_,_,phase,interval,op,_ = ref
            labels[f'q{q}'].add(i)
            if phase and op[2:4]==('GET',200):
                other = 'legit' if actor=='agent' else 'agent'
                key = (phase,interval,op)
                previous = waiting[key,other]
                if previous:
                    pairs[f'q{phase}'].append((previous.popleft(),i))
                else:
                    waiting[key,actor].append(i)
            control = row[1][4]
            for mode, stamps in zip(out,row[2:],strict=True):
                sent,accepted,entered,fetched,low,high,done,issued,arrived,t,m = stamps
                check(0<=accepted<=entered<=fetched<=low<=high<=done)
                check(0<=sent<=issued<=arrived<=t and (mode!='signal' or issued>=entered))
                check(m==(63 if t>=BUDGET else masks[i]))
                c = out[mode]
                if m == 1<<q:
                    c['right'].add(i)
                if (m>>q)&1 == 0:
                    c['excluded'].add(i)
                if m.bit_count()>1:
                    c['ambiguous'].add(i)
                c['before_entry' if t<entered else 'after_entry' if t>entered else 'tie'].add(i)
                if low>t:
                    c['before_use'].add(i)
                for name,u in (('strict',0),('u1',1000),('u10',10000)):
                    if low-t>2*u and BUDGET-t>2*u and control-t>4*u:
                        c[name].add(i)

    labels['all'] = set(masks)
    pairs['all'] = [p for group in pairs.values() for p in group]
    check(len(masks)==6088 and len(labels)==7 and len(pairs['all'])==328)
    check(len({i for pair in pairs['all'] for i in pair})==656)
    saved = json.loads((HERE/'score157.json').read_bytes())
    summary, hits = {}, {}
    for mode,c in out.items():
        valid = c['right']
        hits[mode] = valid & c['strict']
        groups = {}
        for phase,ids in labels.items():
            got = {k:len(ids & c[k]) for k in ('right','excluded','ambiguous')}
            got.update(n=len(ids),active=len(ids & hits[mode] & c['after_entry']))
            for k in ('strict','before_entry','before_use','u1','u10'):
                got[k] = len(ids & valid & c[k])
            target = saved['groups'][KEY+'primary/all/'+mode+'/'+phase]
            check(all(target[k]==v for k,v in got.items()))
            got['strict_before_entry'] = len(ids & hits[mode] & c['before_entry'])
            got['strict_at_entry'] = len(ids & hits[mode] & c['tie'])
            check(got['strict']==got['active']+got['strict_before_entry']+got['strict_at_entry'])
            groups[phase] = got
        matched = {q:dict(n=len(rows),strict=sum({i,j}<=hits[mode] for i,j in rows))
                   for q,rows in pairs.items()}
        check(all(saved['pairs'][KEY+mode+'/'+q]==counts for q,counts in matched.items()))
        after = hits[mode] & c['after_entry']
        for q,rows in pairs.items():
            matched[q]['active'] = sum({i,j}<=after for i,j in rows)
        summary[mode] = dict(groups=groups,pairs=matched)
    gained,lost = len(hits['dispatch']-hits['signal']),len(hits['signal']-hits['dispatch'])
    delta = saved['delta'][KEY+'primary']
    check((gained,lost)==(delta['gained'],delta['lost']))
    return dict(**summary,gained=gained,lost=lost)


if __name__=='__main__':
    try:
        check(len(sys.argv)==2)
        print(json.dumps(recount(Path(sys.argv[1])),sort_keys=True))
    except (ValueError,TypeError,KeyError,OSError,IndexError,zlib.error):
        sys.exit('Recount or validation failed.')
