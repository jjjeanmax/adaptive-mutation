"""Score immutable intake predictions and an independently clocked receiver."""
from base64 import b64decode
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

import live223 as t
from live223 import HERE, a, f, prior, frozen, verify_or_write, check, GAP
from score222 import tally

LIVE = '1e6048c67704dd8e3b0351f44fac53bf9cd70a059356e15c1045e8999feeb925'
DEST = HERE/'score223.json'


def decode(job):
    body,n,digest = job['answers']
    decoded = zlib.decompress(b64decode(body,validate=True))
    width = len(frozen.ARMS)*len(frozen.CUTS)
    check(a.pin(decoded)==digest and len(decoded)==n*width and all(0<x<64 for x in decoded))
    check(sorted(set(job['faults']))==job['faults'] and all(0<=j<n for j in job['faults']))
    return list(zip(*[iter(decoded)]*width,strict=True))


def percentile2(seq,pc):
    """Twice the median for even samples, otherwise twice a nearest-rank value."""
    arr = sorted(seq)
    n = len(arr)
    return (arr[n//2]+arr[(n-1)//2] if pc==50 else 2*arr[(n*pc+99)//100-1])


def recorded():
    d = json.loads(t.DATA.read_bytes())
    check(verify_or_write(t.DATA,d,False)==LIVE and d['pins']==t.pins())
    check(d['times']==list(t.STAMPS) and d['corporate'] is None)
    verify_clocks(d)
    return d


def verify_clocks(d):
    bins = Counter()
    seen = set()
    for r in d['rows']:
        ident = tuple(r['index'])
        check(ident not in seen and len(r['ages'])==2)
        seen.add(ident)
        check(set(r['sizes'])==set(map(str,t.SIZES)))
        masks = [v for pair in r['estimates'] for v in pair]
        check(len(masks)==4 and all(1<=x<=63 for x in masks))
        check(r['duplicated']==[r['estimates'][0]]*2 and r['faulty']['both']==r['estimates'][::-1])
        check(r['faulty']['one']==r['faulty']['missing']==[[63,63]]*2)
        for size,variants in r['sizes'].items():
            check(set(variants)==set(t.WAYS))
            lengths = set()
            for arm,(prep,issue,clocks,got,n,used) in variants.items():
                lengths.add(n)
                work,ready,arrival,poll,receipt,choice,use,end = clocks
                check(0<=work<=ready<=arrival<=poll<=choice<=use<=end)
                check((prep>0)==(arm=='prepared') and prep>=0 and n>0)
                if arm=='control':
                    check(not got and issue==receipt==0)
                else:
                    check(0<issue<=receipt)
                    check(poll<=receipt<=choice if got else receipt>=end)
                check(used==(masks if got and choice<GAP else [63]*4))
                for k,mask in enumerate(used):
                    bins[k//2,k%2,mask] += n
            check(len(lengths)==1)
    check(len(seen)==524 and sorted([*x,y] for x,y in bins.items())==d['bins'])


def archive(root,d):
    cells = defaultdict(Counter)
    labels = {}
    stats = Counter()
    for i,rec in enumerate(f.m.source(root)):
        refs = prior.reference(rec)
        pairs,first = prior.groups(refs)
        for mode in frozen.MODES:
            job = d['jobs'].pop(f'{i}/{mode}')
            choices = decode(job)
            faults = set(job['faults'])
            for pos,(row,ref) in enumerate(zip(choices,refs,strict=True)):
                q = ref[3]
                for j,arm in enumerate(frozen.ARMS):
                    for k,cut in enumerate(frozen.CUTS):
                        key = f'{mode}/{arm}/{cut}/'
                        mask = row[2*j+k]
                        base = row[k]
                        for tag in ('all',f'q{q}','changed' if pos in faults else 'elsewhere'):
                            tally(cells[key+tag],mask,q,base)
                            cells[key+tag]['different'] += int(mask!=base)
                        if pos in first:
                            tally(cells[key+f'first_q{q}'],mask,q,base)
            for q,left,right,_ in pairs:
                if mode=='clean':
                    check((i,left,right) not in labels and refs[left][3]==0 and refs[right][3]==q)
                    labels[i,left,right] = [list(choices[x][:2]) for x in (left,right)],q
                    stats['pairs'] += 1
                    stats['original_margin'] += int(all(refs[x][0]<refs[x][1] for x in (left,right)))
                    stats['equal_time'] += int(refs[left][0]==refs[right][0])
                    stats[f'q{q}'] += 1
                for j,arm in enumerate(frozen.ARMS):
                    for k,cut in enumerate(frozen.CUTS):
                        key = f'{mode}/{arm}/{cut}/'
                        x,y = choices[left][2*j+k],choices[right][2*j+k]
                        for tag in ('pairs',f'pairs_q{q}'):
                            cells[key+tag].update(n=1,both=int(x==1 and y==1<<q),
                                routine_excluded=int(not x&1),target_excluded=int(not y&(1<<q)))
    check(not d['jobs'] and len(labels)==524)
    return cells,labels,stats


def pair_grade(cells,key,qs,estimates,gate=None,common=None,budget=None,control=None):
    timing = gate,common,budget,control
    check(all(x is None for x in timing) or all(type(x) is bool for x in timing))
    def increment(cell,ok):
        cell.update(n=1,correct=int(ok))
        if gate is not None:
            cell.update(timely=int(ok and gate),common=int(ok and common),
                        budget=int(ok and common and budget),control=int(ok and control))
    for k,cut in enumerate(frozen.CUTS):
        sub = key+'/'+cut+'/'
        ok = True
        for phase,pair in zip(qs,estimates,strict=True):
            mask = pair[k]
            success = mask==1<<phase
            ok = ok and success
            for tag in ('all',f'q{phase}'):
                cell = cells[sub+tag]
                increment(cell,success)
                cell.update(excluded=int(not mask&(1<<phase)),ambiguous=int(mask.bit_count()!=1))
        for tag in ('pairs',f'pairs_q{max(qs)}'):
            increment(cells[sub+tag],ok)


def timed(d,labels):
    cells = defaultdict(Counter)
    samples = defaultdict(list)
    for r in d['rows']:
        i,l,h = r['index']
        flip = (i,l,h) not in labels
        expected,phase = labels.pop((i,h,l) if flip else (i,l,h))
        qs = (phase,0) if flip else (0,phase)
        check(r['estimates']==(expected[::-1] if flip else expected))
        for name,value in [('origin',r['estimates']),('duplicated',r['duplicated']),*r['faulty'].items()]:
            pair_grade(cells,name,qs,value)
        for size,variants in r['sizes'].items():
            limit = min(v[2][-2] for v in variants.values())
            ctrl = variants['control'][2][-2]
            for arm,(prep,issue,clocks,got,n,used) in variants.items():
                key = size+'/'+arm
                work,ready,arrival,poll,receipt,choice,use,end = clocks
                for field,value in zip(('prep','issue',*t.STAMPS),(prep,issue,*clocks),strict=True):
                    samples[key+'/'+field].append(value)
                if arm=='control':
                    continue
                gate = got and issue<=receipt<=choice<use<end and use<GAP
                budget = not prep or prep<min(r['ages'])
                cells[key+'/clock'].update(n=1,available=int(got),strict=int(gate),
                    common=int(gate and choice<limit),earlier=int(use<ctrl),
                    equal=int(choice==limit),no_budget=int(not budget),
                    equal_use=int(use==ctrl),ready_250=int(0<receipt<GAP))
                pair_grade(cells,key,qs,[used[:2],used[2:]],gate,
                           gate and choice<limit,budget,gate and use<ctrl)
    check(not labels)
    for cut in frozen.CUTS:
        check(cells['duplicated/'+cut+'/pairs']['correct']==0)
    return cells,{key:[percentile2(seq,50),percentile2(seq,95)] for key,seq in samples.items()}


def audit(root):
    d = recorded()
    cells,labels,composition = archive(root,t.sealed())
    application,times = timed(d,labels)
    return dict(archive=cells,pairs=composition,receiver=application,
                twice_ns_median_p95=times,forecasts=t.LOCK,live=LIVE,
                script=a.c.digest(Path(__file__)),corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = audit(Path(sys.argv[1]))
    print(verify_or_write(DEST,result,len(sys.argv)==3))
