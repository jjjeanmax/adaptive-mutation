"""Verify paired summaries against the predeclared design without live services."""
from collections import Counter
from itertools import product
from math import ceil
import json
from pathlib import Path
import sys


HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


def check(ok):
    if not ok:
        raise ValueError('inconsistent aggregate')


def total(group):
    c = Counter()
    for x in group:
        c.update(x)
    return c


def dispatch():
    result = read('results429b')
    blocks = result['by_block']
    counts = result['counts']
    times = result['times']
    check(read('seal429b')==result['seal'] and result['seal']['blocks']==384)
    check(len(blocks)==24 and len(counts)==136)
    check(total(b['time'] for b in blocks)==times)
    check(all(b['time']['n']==32 for b in blocks))
    check(times['n']==768 and times['window']<=times['before_opening']<=times['observed_before'])
    check(times['read_window']<=times['before_read']<=times['observed_before_read'])
    for k,v in counts.items():
        name,case = k.split('/')
        check(v['n']==(768 if case=='all' else 48))
        check(v['correct']+v['error']+v['unknown']==v['n'])
        check(v['fp']+v['fn']==v['error'])
        check(v['fn']<=v['applied'] and v['fp']<=v['n']-v['applied'])
        check(v['strict']<=v['timely']<=v['read_timely']<=v['correct'])
        check(v['strict']<=v['read_strict']<=v['read_timely'])
        check(v['strict_error']<=v['read_strict_error']<=v['error'])
        for prefix in ('','read_'):
            check(v[prefix+'gained']-v[prefix+'lost']==
                  counts['joined/'+case][prefix+'strict']-v[prefix+'strict'])
        if case=='all':
            check(total(b['rules'][name] for b in blocks)==v)
            check(total(b for label,b in counts.items() if label.startswith(name+'/') and label!=k)==v)
            check(v['strict']+v['strict_error']<=times['window'])
            check(v['read_strict']+v['read_strict_error']<=times['read_window'])
            check(result['improved'][name]==(v['strict']<counts['joined/all']['strict']
                                           and v['error']>=counts['joined/all']['error']))
    check(all(counts['simple/'+s]==counts['joined/'+s] for s in
              [key.split('/')[1] for key in counts if key.startswith('simple/')]
              if s not in ('all','continuation')))
    print('Dispatch',len(blocks),times['n'],times['window'],times['read_window'])


def transitions():
    doc = read('results429')
    check(read('seal429')==doc['seal'] and doc['seal']['blocks']==16)
    blocks = doc['blocks']
    check(len(blocks)==16 and {tuple(b[k] for k in ('pace','dwell','level','change'))
            for b in blocks}==set(product((0,1),(0,1),(3,5),(0,1))))
    check(Counter(b['order'] for b in blocks)==dict(AT=8,TA=8))
    names = ('direct','code','context','version','safe','incident')
    for b in blocks:
        c = b['counts']
        check(b['reset']==1 and c['jobs']['same']==c['jobs']['shared'])
        for end in ('','_loss'):
            for q in range(6):
                tag = end+'/q'+str(q)
                baseline = Counter(c['effect'+tag])
                check(baseline['n']==sum(c.get('match/q'+str(q),{}).values()))
                for name in names:
                    v = Counter(c.get(name+tag,{}))
                    check(v['n']==baseline['n'] and v['common']==baseline['common'])
                    check(v['gained']-v['lost']==v['strict']-baseline['strict'])
                    check(v['new_excl']-v['repaired']==v['excluded']-baseline['excluded'])
                    check(v['n']>=v['exact']+v['excluded']+v['missing'])
                    check(v['strict']<=v['possible_strict']<=v['common']<=v['n'])
                    check(v['strict']+v['clock']+v['absent']==v['own']<=v['exact'])
                    check(v['early']==baseline['early']+v['used'])
                    if q==1:
                        check(total(x for k,x in c.items() if k.startswith(
                            'origin/'+name+end+'/'))==v)
                    e = Counter(c.get('raw/'+name+tag,{}))
                    check(e['n']>=e['excluded']+e['exact'])
                    if q:
                        check(not e['routine'])
                    if name=='safe':
                        check(not e['twin_excluded'] and not e['exact'])
                    else:
                        check(e['twin_excluded']==e['n'])
                a = Counter(c.get('raw/context'+tag,{}))
                d = Counter(c.get('raw/code'+tag,{}))
                check(a['n']==d['n']+a['hidden'] and not d['hidden'])
                if not end:
                    check(c.get('context'+tag)==c.get('code'+tag))
    # Retrospective ceilings at the current information and matched control.
    for end in ('','_loss'):
        ceiling = []
        for q in range(6):
            v=total(b['counts'].get('context'+end+'/q'+str(q),{}) for b in blocks)
            target=ceil(4*v['n']/5)
            check(v['strict']==v['possible_strict'])
            ceiling.append((v['strict'],v['common'],target,max(0,target-v['common'])))
        print('Current, matched, required, extra matches needed:',ceiling)
        for name in ('effect',*names):
            stats=total(b['counts'].get(name+end+'/q'+str(q),{}) for b in blocks for q in range(6))
            print(name+end,*[stats[k] for k in
                'n exact excluded own strict job_strict gained lost new_excl repaired used'.split()])


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--dispatch']))
    dispatch()
    if not sys.argv[1:]:
        transitions()
