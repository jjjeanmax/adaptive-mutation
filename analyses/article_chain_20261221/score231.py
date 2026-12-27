"""Audit sibling vetoes. Use reference assignments only after the forecast seal."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture231 as h
import score230d as prior
from capture231 import HERE,a,check,MODES,NAMES,verify_or_write
from score230d import b,bounds,compare

LOCK = 'f0102881d106c6cdb54e8d55f84379c6548bd1569b6a7abc1bea91b7cedb5776'
DEST = HERE/'score231.json'


def score(folder):
    data = json.loads(h.SEAL.read_bytes())
    check(verify_or_write(h.SEAL,data,False)==LOCK and data['pins']==h.pins())
    check(data['names']==list(NAMES) and data['modes']==list(MODES))
    baseline = json.loads(prior.DEST.read_bytes())
    check(baseline['seal']==h.PREV and baseline['script']==a.c.digest(HERE/'score230d.py'))
    totals = defaultdict(lambda:bounds.extrema([],[],[]))
    diffs = defaultdict(Counter)
    results = defaultdict(lambda:defaultdict(Counter))
    counts = defaultdict(Counter)
    runs = defaultdict(list)
    for part in a.PARTS:
        for i,rec in enumerate(a.source(folder,part)):
            refs = list(b.prev.reference(rec))
            pairs = list(b.paired(refs,list(b.observations(rec))))
            known,coupled,info = bounds.split(rec)
            for mode in MODES:
                prefix = f'{part}/{mode}'
                encoded = data['records'].pop(f'{part}/{i}/{mode}')
                rows = h.decode(encoded)
                check(len(rows)==len(refs)==info['n'])
                batch = counts[prefix]
                batch.update(info)
                batch.update(runs=1,stops=int(bool(encoded[3])))
                batch['peak'] = max(batch['peak'],encoded[4])
                cols = dict(zip(NAMES,zip(*rows,strict=True),strict=True))
                for base,free,strict,last,tail,valid,skip in rows:
                    check(free in (base,16))
                    check(all(m in (base,free) for m in (strict,last,tail,valid,skip)))
                    if base!=free:
                        check([m==free for m in (strict,skip,valid,tail,last)]==
                              sorted(m==free for m in (strict,skip,valid,tail,last)))
                for name,col in cols.items():
                    k = f'{prefix}/{name}'
                    estimate = bounds.extrema(known,coupled,col)
                    bounds.integrate(totals[k],estimate)
                    diff,cells = compare(col,cols['base'],refs,pairs,known,coupled)
                    diff['all_pass'] = int(all(row[4][0] and bounds.robust(row) for row in estimate))
                    diff['q4_pass'] = int(estimate[4][4][0]>0 and bounds.robust(estimate[4]))
                    diff['six'] = int(all(row[4][0] for row in estimate))
                    diff['rescued_q0'] = sum(1 for j,(_,y,*_) in enumerate(refs)
                        if y==0 and cols['base'][j]&1 and not cols['unrestricted'][j]&1 and col[j]&1)
                    diffs[k].update(diff)
                    if name!='base':
                        runs[k].append([diff[n] for n in ('n','changed','min_gain','max_extra',
                                                          'lost_pairs','gained_pairs','rescued_q0')])
                    for cell,values in cells.items():
                        results[k][cell].update(values)
    check(not data['records'] and counts==baseline['counts'])
    controls = {}
    for prefix in counts:
        base = prefix+'/base'
        old = prefix+'/preferred'
        check(results[base]==baseline['known_lane'][old])
        check(bounds.summarize(totals[base])==baseline['limits'][old])
        check(results[prefix+'/unrestricted']['q0']['new_errors']==
              baseline['known_lane'][prefix+'/preferred_relay']['q0']['new_errors'])
        for name in ('fixed','common'):
            k = f'{prefix}/{name}'
            controls[k] = dict(threshold=81 if name=='fixed' else 50,
                known=baseline['known_lane'][k],limits=baseline['limits'][k])
    return dict(seal=LOCK,base=h.PREV,script=a.c.digest(Path(__file__)),controls=controls,
                counts=counts,delta=diffs,known_lane=results,
                limits={k:bounds.summarize(v) for k,v in totals.items()},
                runs=runs,run_fields=['n','changed','min_gain','max_extra','lost_pairs',
                                      'gained_pairs','rescued_q0'],
                transfer={k:bool(d['min_gain'] and not d['max_extra'] and not d['lost_pairs'])
                          for k,d in diffs.items() if k in runs},timely=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
