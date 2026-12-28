"""Independently verify 276D and 277C using shared external control limits.

Run from this directory with only the local R08B root. No estimator,
serialized reference labels, scorer modules or live trials are called.
"""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import sys
import zlib

from verify272c import OLD, HERE, MAXIMUM, archive, labels, require, unpack
from verify276d import deadlines

BASE = '2877c5151ff0c41ae349f2801450dfa2e4db44a490c54e3baf4c95a68a1c124a'
MASKS = '04e82a8f83a8d734da3fe245b85d3f6bb3ed4861a55ccacbc981dc4f3e218e8d'
FULL = (4,5,10,11)
SHIFTS = (*range(0,800,100), *range(10000,26000,1000))
MODES = ('clean', *(f'both_{variant}/{offset}'
                    for variant in ('single','bursts') for offset in SHIFTS))
STAGES = ('correct','strict','common')
PATHS = ('old','new')


def read(file):
    return (HERE/file).read_bytes().replace(b'\r\n',b'\n')


def runs(file,lock):
    raw = read(file)
    require(sha256(raw).hexdigest()==lock)
    doc = json.loads(zlib.decompress(b64decode(raw.strip(),validate=True)))
    require(doc['clock_unit_ns']==100)
    require(doc['corporate'] is doc['original_delivery'] is None)
    expected = {f'{i}/{m}' for i in FULL for m in MODES}
    require(len(expected)==196 and set(doc['runs'])==expected)
    return doc['runs']


def masks(entry,n):
    encoded,count,digest = entry
    data = zlib.decompress(b64decode(encoded,validate=True))
    require(count==n and len(data)==7*n and sha256(data).hexdigest()==digest)
    return data[::7]


def clocks(segment,y):
    # All clock values become integral ns before taking shared minima.
    rows = []
    for row,expected in zip(unpack(segment,'<11Q3B',len(y)),y,strict=True):
        stamps = tuple(100*t for t in row[:11])
        obs,used,failed = row[-3:]
        require(min(stamps)>0 and tuple(sorted(stamps[4:]))==stamps[4:])
        require(1<=obs<=63 and obs==expected and failed in (0,1))
        require(not failed or obs==63)
        require(used==(obs if stamps[7]<MAXIMUM else 63))
        rows.append((*stamps,obs,used,failed))
    require(len(rows)==len(y))
    return rows


def count(row,phase,local,all_modes):
    controls = row[:4]
    _,issued,received,_,registered,completed,_,observed,used,failed = row[4:]
    require(0<all_modes<=local<=MAXIMUM)
    truth = 1<<phase
    correct = not failed and observed==truth
    admitted = correct and used==truth and received>issued
    # A slowdown in either measured path cannot extend its own registration limit.
    timely = admitted and registered<local and registered<completed
    shared = admitted and registered<all_modes and registered<completed
    return dict(n=1,correct=int(correct),excluded=int(not truth&observed),
                used_excluded=int(not truth&used),failed=failed,
                lost_receipt=int(correct and received==issued),
                expired=int(correct and received>issued and used!=truth),
                strict=int(timely),common=int(shared),late=int(admitted and not timely),
                common_late=int(admitted and not shared),slower=int(completed>max(controls)))


def pair_counts(left,right,stage):
    x = [v[stage] for v in left]
    y = [v[stage] for v in right]
    a,b,u,v = len(x),len(y),sum(x),sum(y)
    return dict(strata=1,pairs=min(a,b),left=a,right=b,left_correct=u,right_correct=v,
                head=sum(p*q for p,q in zip(x,y)),
                tail=sum(p*q for p,q in zip(reversed(x),reversed(y))),
                minimum=max(0,u+v-max(a,b)),maximum=min(u,v),
                combinations=a*b,combinations_correct=u*v)


def compare(expected,actual,scope):
    if expected!=actual:
        raise ValueError(f'277C disagrees in {scope}')


class Recount:
    def __init__(self):
        self.passes = defaultdict(Counter)
        self.modes = defaultdict(lambda:defaultdict(Counter))
        self.cells = {}
        self.costs = {}
        self.failures = []

    def step(self,i,m,events,truth,local,common):
        tag = f'{i}/{m}'
        require(tag not in self.cells)
        cells = [Counter() for q in range(6)]
        pairs = defaultdict(lambda:([],[]))
        delta_twice = []
        for row,(phase,first,sig,side),cut,bound in zip(events,truth,local,common,strict=True):
            info = count(row,phase,cut,bound)
            cells[phase].update(info)
            self.modes[m]['all'].update(info)
            if first:
                self.modes[m]['first'].update(info)
            if sig and sig[0]==3:
                pairs[sig][int(side)].append(info)
            delta_twice.append(2*row[9]-row[2]-row[3])
        self.costs[tag] = median(delta_twice)/2
        require(all(c['n']>0 for c in cells))
        self.cells[tag] = [dict(c) for c in cells]
        for stage in STAGES:
            for x,y in pairs.values():
                if x and y:
                    self.modes[m]['pair_'+stage].update(pair_counts(x,y,stage))
            ok = True
            for q,c in enumerate(cells):
                n = c['n']
                exclusions = max(c['excluded'],c['used_excluded'])
                if c[stage]<n-n//5 or exclusions>n//20:
                    ok = False
                    self.failures.append(dict(i=i,mode=m,phase=q,stage=stage,n=n,
                                              actual=c[stage],need=n-n//5,excluded=exclusions))
            self.passes[m][stage]+=int(ok)

    def verify(self,branch,doc):
        totals = defaultdict(Counter)
        for m,t in self.modes.items():
            require(t['all']['n']==2311 and t['first']['n']==48)
            require(all(t['pair_'+k]['pairs']==2 for k in STAGES))
            for stage in STAGES:
                passed = self.passes[m][stage]
                for scope in ('all',m.partition('/')[0]):
                    totals[scope][stage+'_runs'] += passed
                    totals[scope][stage+'_sets'] += int(passed==4)
        require(len(self.cells)==196 and len(self.modes)==49)
        compare(doc['cells'],self.cells,branch+'/cells')
        compare(doc['median_cost_ns'],self.costs,branch+'/costs')
        compare(doc['modes'],{m:{k:dict(v) for k,v in c.items()}
                              for m,c in self.modes.items()},branch+'/modes')
        compare(doc['passes'],{m:dict(v) for m,v in self.passes.items()},branch+'/passes')
        compare(doc['summary'],{k:dict(v) for k,v in totals.items()},branch+'/summary')
        def ordered(items):
            return sorted(items,key=lambda v:(v['i'],v['mode'],v['stage'],v['phase']))
        compare(ordered(doc['errors']),ordered(self.failures),branch+'/errors')


def audit(root):
    doc = json.loads(read('score277c.json'))
    source = [archive(name)['runs'] for name in (*OLD,'273b','276b')]
    extra,recent = archive('272c')['controls'],archive('276c')['runs']
    require(doc['old']['seal']==BASE)
    inputs = {'old':runs('records276d.zb64',BASE),
              'new':runs('records277c.zb64',doc['new']['seal'])}
    original = read('forecasts274d.json')
    require(sha256(original).hexdigest()==MASKS)
    reference = json.loads(original)['records']
    both = {path:Recount() for path in PATHS}
    full = []
    for i,truth in enumerate(labels(root)):
        if len(set(y[0] for y in truth))!=6:
            continue
        full.append(i)
        limits = deadlines(i,len(truth),source,extra,recent)
        common = list(limits)
        blocks = {}
        for m in MODES:
            tag = f'{i}/{m}'
            expected = masks(reference[tag],len(truth))
            events = {p:clocks(inputs[p].pop(tag),expected) for p in PATHS}
            # Prior history and all eight paired controls at exactly this position.
            local = [min(limit,*a[:4],*b[:4])
                     for limit,a,b in zip(limits,events['old'],events['new'],strict=True)]
            common = list(map(min,common,local))
            blocks[m] = events,local
        for m,(rows,local) in blocks.items():
            for p in PATHS:
                both[p].step(i,m,rows[p],truth,local,common)
    require(tuple(full)==FULL and not any(inputs.values()))
    for p in PATHS:
        both[p].verify(p,doc[p])
    print('Verified two archives of 113239 observations each, 196 paired runs, '
          '49 modes, exact masks, deadlines, firsts, q0/q3 pairs, costs and phase gates')


if __name__=='__main__':
    require(len(sys.argv)==2)
    audit(Path(sys.argv[1]))
