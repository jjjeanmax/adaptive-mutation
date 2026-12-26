"""Evaluate complementary sensor data after sealing transfer predictions."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import cross177 as cross
from cross177 import HERE,check,digest,c,save,prior,PROJECT

PIN = '8e53c29050b8f447a10ab8ff22c3327df2d5ca66f8bf1eae96fca6ea73674ee6'


def forecasts():
    check(digest(HERE/'crosssealed177.json')==PIN)
    doc = c.read('crosssealed177')
    check(doc['source']==prior.PIN and doc['shift']==cross.SHIFT and
          tuple(doc['names'])==PROJECT and doc['pins']==cross.pins())
    check(set(doc['shift_counts'])=={f'{i}/{w}/{j}' for i in range(12)
                                    for w in (1,5) for j in range(10*w)})
    check(all(sum(doc['shift_counts'][f'{i}/{w}/{j}'] for i in range(12))==6088
              for w in (1,5) for j in range(10*w)))
    return doc


def compare(rows):
    results = [rows[f'q{i}'] for i in range(6)]
    total = rows['all']
    return dict(phase_gains=[v['gain'] for v in results],
                relative=all(v['gain']>0 for v in results) and not any(
                    total[k] for k in ('loss','introduced','new_false_quiet')),
                before_time=[v['total']>0 and 5*v['right']>=4*v['total'] and
                             20*v['excluded']<=v['total'] for v in results])


def score(folder):
    doc = forecasts()
    totals,gaps = (defaultdict(lambda:defaultdict(Counter)) for _ in range(2))
    changes = defaultdict(Counter)
    unbound = Counter()
    for part in ('test','r06'):
        for i,rec in enumerate(c.model.partition(folder,part)):
            n,rows = doc['entries'].pop(f'{part}/{i}')
            _,labels,unknown = c.model.b.conditional(rec)
            check(n==unknown and set(rows)==set(c.MODES))
            unbound[part] += n
            for mode in c.MODES:
                count,*trace = rows[mode]
                hidden = tuple(c.r.losses(len(labels),mode,i))
                check(count==sum(hidden))
                data = c.recover(trace,3)
                for name,seq in zip(PROJECT,data,strict=True):
                    key = f'{part}/{mode}/{name}'
                    # Delta columns compare every arm with the two surviving fields.
                    per = defaultdict(Counter)
                    for q,value,old,lost in zip(labels,seq,data[1],hidden,strict=True):
                        prior.account(totals[key],value,q,old)
                        prior.account(per,value,q,old)
                        if lost:
                            prior.account(gaps[key],value,q,old)
                    changes[key].update(n=1)
                    for field in ('introduced','gain','loss','new_false_quiet'):
                        changes[key][field] += int(per['all'][field]>0)
    check(not doc['entries'])
    controls = {}
    for mode in c.MODES:
        raw = {}
        for part,tasks in doc['external'].items():
            raw[part]=[task[mode][1:] for task in tasks]
        controls[mode]=prior.external(raw,PROJECT)
    criteria = {key:compare(value) for key,value in totals.items() if key.endswith('/repeat')}
    return dict(seal=PIN,scores=totals,changes=changes,unbound=unbound,gaps=gaps,
                checks=criteria,controls=controls,receipt_times=None,corporate_validation=None)


if __name__=='__main__':
    save('crossscore177',score(Path(sys.argv[1])),sys.argv[2:])
