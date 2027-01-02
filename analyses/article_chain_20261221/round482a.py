"""Post hoc decomposition of 482A phase predictions, aggregate stdout only.

A = original D=64 filter. B = pool all previous outcomes without the last
grid projection, only when a reply was delivered. C = actual binary branch,
including the original zero-mass fallback. Earlier projections are common.
No new predictions are used for tuning. No network, staging or raw export.
"""
from collections import Counter, defaultdict
from functools import lru_cache
import json
from math import fsum
import os
from pathlib import Path
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture482a as run
from capture470 import c
from phase_bit482 import History, QUESTIONS
from phase_forward464c import report
from phase_preflight464e import infer
from verify470 import digest,reference
from verify_memory457 import FOLDER, LAB, read, require, git

SEAL='80c6fc0adafeb1228438537fc85d55e02beb6652'
SUMMARY='abcb205577302f2db28faf8916ad81aa40eacb65300df5d3f5be3f21723fd7a3'
DIAGNOSTIC='512179dca24093335b6e0f24984a78535f5221fe69f7a845dc9e8988960b811e'
WIDTH=run.N+len(QUESTIONS)


def verify_inputs():
    saved=reference('482a',SUMMARY)
    seal=saved['seal']
    require(seal==run.load('seal482a.json'),'seal')
    name=FOLDER+'seal482a.json'
    require(git('show',SEAL+':'+name)==read(name).encode(),name)
    require(git('rev-parse',SEAL+'^').decode().strip()==seal['program'],'program')
    for path in [FOLDER+'PLAN482A.md',FOLDER+'capture482a.py',
                 LAB+'phase_bit482.py',LAB+'phase_forward464c.py',
                 LAB+'phase_scope467.py',LAB+'phase_preflight464e.py']:
        require(git('show',seal['program']+':'+path)==read(path).encode(),path)
    for p in [*(c.a.BASE/p for p in c.a.PINS),*(c.ROOT/v[0] for v in c.PINS.values())]:
        require(p.drive.upper() in ('C:','F:') and c.safe(p).is_file(),'local input')
    model=run.trained()
    records,pins=[],[]
    for src,public,facts,_ in run.material(False):
        pred=[run.trace(model,line) for line in public]
        pins.append(run.seal_digest((src,public,pred)))
        records.append((src,public,facts,zlib.compress(json.dumps(pred).encode(),1)))
    require(len(pins)==seal['blocks']==324 and run.seal_digest(pins)==seal['observations'],
            'archived inputs and answers')
    require(dict(seal=seal,**run.score(records,pins))==saved,'complete 482a summary')
    run.audit(saved)
    return model,records,saved


def diagnose(model,records):
    @lru_cache(maxsize=16384)
    def pooled(prior,last,op):
        rows=model._masses(prior,last,op)
        mask=report(tuple(map(fsum,zip(*rows.values(),strict=True))))[0]
        # A separate, normalized sum-product step with no intermediate grid.
        weights={v:n/64 for v,n in prior}
        posterior,_=infer(model.options,weights,last,None)
        require(infer(model.options,posterior,op,None)[1][0]==mask,'unrounded mask')
        return mask

    tables=defaultdict(Counter)
    mismatch=Counter()
    pair=[run.RULES.index(r+'_phase') for r in ('fixed','value')]
    for src,public,raw,packed in records:
        windows={}
        for q,i in run.early(raw):
            if i is None:
                for policy in QUESTIONS:
                    tables[src,'entry',policy,q][None]+=1
            else:
                require(i not in windows,'duplicate first')
                windows[i]=q
        data=json.loads(zlib.decompress(packed))
        for lane,(line,encoded) in enumerate(zip(public,data,strict=True)):
            h=History()
            buf=bytes.fromhex(encoded)
            for i,(op,prior) in enumerate(line):
                q=raw[1][lane][i][1]
                entry=lane==1 and i in windows
                if entry:
                    require(windows.pop(i)==q,'wrong window')
                off=i*WIDTH
                a=buf[off]
                if buf[off+pair[0]]!=buf[off+pair[1]]:
                    mismatch[src,'all']+=1
                    if entry:
                        mismatch[src,'entry']+=1
                last=h.tail[0] if h.tail else None
                absent409=bool(last and 409 not in model.codes[last])
                b=pooled(h.prior,last,op) if last and prior is not None else a
                for j,policy in enumerate(QUESTIONS):
                    signal=buf[off+run.N+j]
                    actual=buf[off+2+j*3]
                    delivered=signal>=2
                    middle=b if delivered else a
                    unsupported=bool(policy=='fixed' and absent409 and delivered)
                    if not delivered:
                        require(a==actual,'absent bit changed prediction')
                    if unsupported:
                        # A positive reply outside training support falls
                        # back to A. A negative reply must pool all rows.
                        require(actual==(a if signal==3 else b),'409 support')
                    cell=(a,middle,actual,signal,unsupported)
                    tables[src,'all',policy,q][cell]+=1
                    if entry:
                        tables[src,'entry',policy,q][cell]+=1
                h=model.append(h,op)
        require(not windows,'lost window')
    return tables,mismatch


def summarize(cells,q):
    y=1<<q
    counts=Counter()
    for cell,n in cells.items():
        counts['n']+=n
        if cell is None:
            counts['empty']+=n
            continue
        a,b,c0,signal,unsupported=cell
        counts['received']+=n*(signal>=2)
        counts['back']+=n*(a==c0 and a!=b)
        counts['both']+=n*(len({a,b,c0})==3)
        for key,mask in zip('ABC',(a,b,c0)):
            counts[key+'H']+=n*(mask==y)
            counts[key+'E']+=n*(not mask&y)
        for label,x,z in [('AB',a,b),('BC',b,c0),('AC',a,c0)]:
            counts[label+'change']+=n*(x!=z)
            counts[label+'fixed']+=n*int(not x&y and bool(z&y))
            counts[label+'harm']+=n*int(bool(x&y) and not z&y)
            counts[label+'gain']+=n*(x!=y and z==y)
            counts[label+'loss']+=n*(x==y and z!=y)
        if unsupported:
            counts['unsupported']+=n
            counts['outside_yes']+=n*(signal==3)
            counts['outside_changed']+=n*(a!=c0)
            counts['outside_fixed']+=n*int(not a&y and bool(c0&y))
            counts['outside_harm']+=n*int(bool(a&y) and not c0&y)
    for label in ('AB','BC','AC'):
        left,right=label
        require(counts[left+'E']-counts[right+'E']==counts[label+'fixed']-counts[label+'harm'],label)
        require(counts[left+'H']-counts[right+'H']==counts[label+'loss']-counts[label+'gain'],label)
    require(counts['ACchange']==counts['ABchange']+counts['BCchange']-
            2*counts['back']-counts['both'],'reversal accounting')
    return counts


def totals(tables,saved):
    results={}
    for src in run.SOURCES:
        for part,section in [('all','by'),('entry','entry')]:
            for policy in QUESTIONS:
                rows=[]
                for q in range(6):
                    t=summarize(tables[src,part,policy,q],q)
                    base=Counter(saved[section][f'{src}/base/q{q}'])
                    after=Counter(saved[section][f'{src}/{policy}_phase/q{q}'])
                    key=f'{src}/{part}/{policy}/q{q}'
                    require(t['n']==base['n']==after['n'] and t['empty']==base['empty']==after['empty'],key)
                    require(t['AH']==base['h'] and t['AE']==base['e'] and
                            t['CH']==after['h'] and t['CE']==after['e'],key)
                    require(all(t['AC'+field]==after[field] for field in ('fixed','harm','gain','loss')),key)
                    require(t['received']==saved['signal'].get(key,{}).get('received',0),key)
                    rows.append(t)
                results[src,part,policy]=rows
    return results


def show(name,t):
    def fields(*keys):
        return '/'.join(str(t[k]) for k in keys)
    print(name,fields('n','empty','received'),*(fields(s+'H',s+'E') for s in 'ABC'),
          *(fields(s+'change',s+'fixed',s+'harm') for s in ('AB','BC','AC')),
          fields('back','both'),fields('unsupported','outside_yes','outside_changed',
                                        'outside_fixed','outside_harm'))


def main():
    require(sys.argv[1:]==['--verify'],'use --verify')
    os.environ['GIT_NO_LAZY_FETCH']='1'
    model,records,saved=verify_inputs()
    print('482a seal, 324 blocks and complete original summary verified.',flush=True)
    tables,mismatch=diagnose(model,records)
    results=totals(tables,saved)
    fp=digest({'/'.join(k):v for k,v in results.items()})
    require(fp==DIAGNOSTIC,'diagnostic fingerprint')
    print('fixed vs value, differing phase masks on all / first windows:')
    for src,n in zip(run.SOURCES,(6,47,132),strict=True):
        require(mismatch[src,'all']==n and mismatch[src,'entry']==0,(src,'fixed vs value'))
        print(src,mismatch[src,'all'],mismatch[src,'entry'])
    print('A=grid, B=pooled only on delivery, C=reply. N/empty/received A:H/E B:H/E C:H/E',
          'AB:changed/fixed/harm BC:changed/fixed/harm AC:changed/fixed/harm',
          'reversed/all-different 409-outside-model:received/yes/changed/fixed/harm')
    for key,rows in results.items():
        show('/'.join(key),sum(rows,Counter()))
    print('Phase detail for altered responses')
    for key,rows in results.items():
        for q,t in enumerate(rows):
            if t['ABchange'] or t['BCchange']:
                show('/'.join(key)+f'/q{q}',t)
    print('Diagnostic fingerprint',fp)


if __name__=='__main__':
    main()
