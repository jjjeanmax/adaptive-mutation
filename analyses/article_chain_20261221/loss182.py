"""Post hoc deletion of delivered object receipts, before updating history.

The source is the catalog log. One confirmed link per request is always
available separately. Never apply the old timing to a changed history.
"""
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
from pathlib import Path
import sys
import score182 as s
from score182 import a, c, check, HERE, digest, save
from phase_request_catalog import Confirmed, Result

PATTERNS = ('none','all','even','odd',*(f'skip{d}' for d in range(10)))


def keep(mode,group):
    if mode=='none':
        return False
    if mode=='all':
        return True
    if mode in ('even','odd'):
        return group%2==int(mode=='odd')
    check(mode in PATTERNS[4:])
    return group%10!=int(mode[-1])


def replay(events, lost, tape):
    groups = c.r.batches(events)
    results = {}
    for mode in PATTERNS:
        issued = bytearray()
        obs = Confirmed(*c.setup())
        expected, affected, skipped = 0,0,0
        for g,((tick,items),(seq,arms)) in enumerate(zip(groups,tape,strict=True)):
            service = arms[3][4]
            received = tuple(Result(*r) for r in service)
            gen,first = received[0][:2]
            current = tuple(x for _,x,_ in items)
            losses = sum(lost[i] for i,_,_ in items)
            wire = tuple(c.Missing(x.query.request,x.query.before) if lost[i] else x for i,x,_ in items)
            mask = obs.submit(tick,wire,current,gen,first,256)
            check(obs.valid and len(mask)==len(items))
            issued.extend(mask)
            # Only the result channel is interrupted. Original links arrive independently.
            if keep(mode,g):
                expected += losses
            else:
                skipped += 1
                affected += bool(losses)
                received = (None,)*len(items)
            check(obs.commit(tuple(link for _,_,link in items),received))
            if mode in ('none','all'):
                check(list(mask)==arms[2 if mode=='none' else 3][2])
            if g==0:
                check(list(mask)==arms[3][2])
        check(expected==obs.restored and len(issued)==len(lost))
        results[mode] = (bytes(issued),expected,affected,skipped)
    return results


def report(root):
    check(digest(HERE/'times182.json')==s.TIME)
    a.c.p.p.provenance(root)
    doc = c.read('times182')
    check(doc['pins']==s.run.pins() and doc['forecasts']==s.run.PARENTS)
    cells = defaultdict(Counter)
    forecasts = {}
    cases = []
    with ProcessPoolExecutor(max_workers=4) as pool:
        for i,rec in enumerate(c.model.b.m.source(root)):
            events = c.model.b.m.incoming(rec)
            for mode in ('single','bursts'):
                lost = tuple(c.r.losses(len(events),mode,i))
                tape = a.c.p.p.unpack(doc['batches'][f'{mode}/256/{i}'])
                cases.append((i,mode,rec,lost,pool.submit(replay,events,lost,tape)))
        for i,mode,rec,lost,job in cases:
            result = job.result()
            refs = s.reference(rec)
            pairs = list(s.matching(refs,False))
            check(len(refs)==len(lost))
            for variant,(values,count,affected,skipped) in result.items():
                name = mode+'/'+variant
                forecasts[f'{name}/{i}'] = sha256(values).hexdigest()
                total = cells[name+'/all']
                total.update(hidden=sum(lost),restored=count,affected=affected,skipped=skipped)
                for pos,(row,v) in enumerate(zip(refs,values,strict=True)):
                    q = row[3]
                    old = result['none'][0][pos]
                    full = result['all'][0][pos]
                    bit = 1<<q
                    for cell in (total,cells[name+f'/q{q}']):
                        cell.update(n=1,primary=int(bit==v),issue_excluded=int(not (bit & v)),
                            new_vs_none=int(not (bit & v) and bool(bit & old)),
                            new_vs_all=int(not (bit & v) and bool(bit & full)),
                            false_quiet=int(q!=0 and v==1))
                for q,left,right in pairs:
                    total.update(pairs=1,joint=int(values[left]==1 and values[right]==(1<<q)))
    criteria = {}
    for mode in ('single','bursts'):
        for variant in PATTERNS:
            name = mode+'/'+variant
            cell = cells[name+'/all']
            check(cell['pairs']==328 and cell['n']==6088)
            criteria[name] = s.absolute([cells[name+f'/q{q}'] for q in range(6)])
        check(sum(cells[mode+'/'+m+'/all']['restored'] for m in ('odd','even'))==
              cells[mode+'/all/all']['hidden'])
        check(sum(cells[mode+'/'+m+'/all']['restored'] for m in PATTERNS[4:])==
              9*cells[mode+'/all/all']['hidden'])
    return dict(source=s.TIME, hashes=forecasts,counts=cells,absolute_before_delivery=criteria,
                delivery=None,corporate_validation=None)


if __name__=='__main__':
    save('loss182',report(Path(sys.argv[1])),sys.argv[2:])
