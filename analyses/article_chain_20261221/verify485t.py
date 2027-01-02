"""Aggregate-only audit of 485T. No acquisition, model, network or raw data.

Checks feasible paired timing counts, changes within sessions, and receiver
roles against older files. Summary quantiles cannot reconstruct the order of
local clocks or identify the cause of an outlier.
"""
from collections import Counter, defaultdict
from copy import deepcopy
from pathlib import Path
import os
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import size, digest, reference
from verify484c import DESIGN, RULES, VIEWS, FP as PREVIOUS, split

PROGRAM = '08635bfcb1e2a588d44c72b20f26cfae0919e2c8'
REV = '81771f3bcf41938f9ce0e9fe842a97ae9b5caecf'
FP = 'dd0156e1932e1f38c8561054ba9e696bae87c79e4e93dfd44ab15d7103448c22'
MODES = ('early','product')
LIMITS = ('strict','allcost')
TAGS = ('empty','none','unique','multi')
FIELDS = ('n empty h e early_own early_strict early_allcost product_own product_strict '
          'product_allcost gain_strict loss_strict gain_allcost loss_allcost')


def feasible(r,label):
    size(r,FIELDS,label)
    h = r['h']
    require(h+r['e']+r['empty']<=r['n'],label)
    for m in MODES:
        require(r[m+'_allcost']<=r[m+'_strict']<=r[m+'_own']==h,label)
    for k in LIMITS:
        left,right = r['early_'+k],r['product_'+k]
        gain,loss = r['gain_'+k],r['loss_'+k]
        require(left-loss==right-gain>=0 and left+gain<=h,label)
    # Of the strict successes shared by both engines, some passed both
    # cost gates. Others can pass just one gate. Enough slots must exist.
    common = r['early_strict']-r['loss_strict']
    both = r['early_allcost']-r['loss_allcost']
    require(both+sum(max(0,r[x+'_allcost']-r[x+'_strict']) for x in ('gain','loss'))
            <=common,label)


def session(row,counts,key):
    size(row,'n '+' '.join(k+'_'+x for k in LIMITS
                          for x in ('plus','minus','same','better','worse')),key)
    require(0<row['n']<=min(counts['n'],DESIGN[key[:3]][0]),key)
    for k in LIMITS:
        up,down,same,plus,minus = (row[k+'_'+x] for x in
                                   ('better','worse','same','plus','minus'))
        require(up+down+same==row['n'] and up<=plus and down<=minus,key)
        require(bool(up)==bool(plus) and bool(down)==bool(minus),key)
        require(counts['gain_'+k]-plus==counts['loss_'+k]-minus>=0,key)


def clocks(d,old):
    schema = 'n receipts multi early_first early_faster product_faster equal_time null'
    schema += ' '+' '.join(m+'_'+k for m in MODES
                           for k in ('own','strict','allcost','back','tie'))
    columns = {'open','copy','null',*MODES}
    columns.update(m+'_'+k for m in MODES for k in ('issue','busy','work','receipt'))
    require(set(d['clock'])==set(DESIGN) and
            set(d['timing'])=={s+'/'+c for s in DESIGN for c in columns},'clock keys')
    for s,(_,n,first,amb,_,_) in DESIGN.items():
        w = d['clock'][s]
        size(w,schema,s)
        require(w['n']==n and w['multi']==amb and
                w['receipts']==old['clock'][s]['receipts']>=n-first+amb,s)
        require(w['null']<=n and w['early_first']<=n and
                sum(numbers(w,'early_faster product_faster equal_time'))==n,s)
        t = {c:d['timing'][s+'/'+c] for c in columns}
        for c,q in t.items():
            require(len(q)==5 and all(type(x) is int and x>=0 for x in q)
                    and sorted(q[1:])==q[1:]
                    and q[0]==(w['receipts'] if c.endswith('_receipt') else n),(s,c))
        for m in MODES:
            require(w[m+'_own']==n and w[m+'_back']==t[m+'_busy'][-1]==0,s)
            require(w[m+'_allcost']<=w[m+'_strict']<=n-w[m+'_tie'],s)
            # If one duration always dominates another on matched positions,
            # its order statistics cannot be smaller at any of the four ranks.
            require(all(a<b and a<=c for a,b,c in zip(t[m+'_issue'][1:],t[m][1:],
                         t[m+'_work'][1:],strict=True)),(s,m))
            require(t[m+'_receipt'][-1]<=t[m+'_work'][-1]<250_000_000,(s,m))
            require(w[m+'_strict']-w[('early' if m=='product' else 'product')+'_strict']
                    <=w[m+'_faster'],s)


def validate(d,old,roles,seal):
    require(set(d)==set(VIEWS)|{'splits','sessions','timing','clock','seal'},'sections')
    require(d['seal']==seal and seal['program']==PROGRAM and
            seal['product']==dict(phase=858,direct=159,states=1710,transitions=15390,
                                  unique=1885),'commitment')
    for f in ('observations','blocks','rules','training'):
        require(seal[f]==old['seal'][f],f)
    clocks(d,old)
    sums,totals = defaultdict(Counter),defaultdict(Counter)
    incidence = {}
    for key,r in d['splits'].items():
        s,v,m,q,t = key.split('/')
        require(v in VIEWS and t in TAGS and f'{s}/{m}/{q}' in old[v],key)
        feasible(r,key)
        require(r['n'] and r['empty']==(r['n'] if t=='empty' else 0),key)
        require(incidence.setdefault((s,v,q,t),r['n'])==r['n'],key)
        sums[f'{s}/{v}/{m}/{q}'].update(r)
        totals[s,v,m,t].update(r)
        if v!='paired' and t=='none':
            for e in MODES:
                require(r[e+'_strict']==r[e+'_allcost'],key)
        if v=='paired':
            entry = d['splits'][f'{s}/entry/{m}/{q}/{t}']
            require(r['n']<=entry['n'] and r['h']<=entry['h'],key)
            for e in MODES:
                for k in LIMITS:
                    require(r[e+'_'+k]<=entry[e+'_'+k],key)
    for v in VIEWS:
        require(set(d[v])==set(old[v]),v)
        for key,r in d[v].items():
            s,m,q = key.split('/')
            feasible(r,key)
            require(numbers(r,'n h e empty')==numbers(old[v][key],'n h e empty'),key)
            group = f'{s}/{v}/{m}'
            require(dict(sums[group+'/'+q])==r,key)
            sums[group].update(r)
            if m!='phase':
                require(d['sessions'][group+'/'+q]['n']==d['sessions'][f'{s}/{v}/phase/{q}']['n']
                        and d['sessions'][group]['n']==d['sessions'][f'{s}/{v}/phase']['n'],key)
    require(set(sums)==set(d['sessions']),'session keys')
    for key,row in sums.items():
        session(d['sessions'][key],row,key)
    for src,(count,n,first,amb,entries,empty) in DESIGN.items():
        for rule in RULES:
            k = f'{src}/by/{rule}'
            r = sums[k]
            require(d['sessions'][k]['n']==count and r['n']==n,k)
            require([totals[src,'by',rule,t]['n'] for t in TAGS]
                    ==[0,first,n-first-amb,amb],k)
            require(numbers(sums[f'{src}/entry/{rule}'],'n empty')==(entries,empty),k)
            for e in MODES:
                for t in LIMITS:
                    col = e+'_'+t
                    require(0<=d['clock'][src][col]-r[col]<=n-r['h'],k)
            require(r['gain_strict']<=d['clock'][src]['product_faster'] and
                    r['loss_strict']<=d['clock'][src]['early_faster'],k)
            # q0 contains true routine work and some scenario preparation.
            z = Counter()
            for who in ('legit','agent'):
                z.update(roles['roles'].get(f'{src}/{who}/{rule}',{}))
            require(numbers(z,'n h e')==numbers(sums[k+'/q0'],'n h e'),k)
            if src!='r06':
                continue
            for i in range(6):
                q = f'q{i}'
                for v,prefix in (('by',''),('entry','entry_')):
                    x = d['splits'].get(f'r06/{v}/{rule}/{q}/multi',{})
                    gaps = [y for name,y in roles['gaps'].items() if name.endswith('/'+q)]
                    a = sum(y.get(prefix+rule,0) for y in gaps)
                    b = sum(y.get('entry' if prefix else 'n',0) for y in gaps)
                    require(numbers(x,'n e')==(b,a),(v,rule,q))


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    doc = source('485t',REV,extra=('capture484c.py','capture484.py','capture470.py',
                 'capture471.py','capture480c.py','capture482a.py','@phase_overlap484c.py',
                 '@phase_notice484.py','@phase_product485.py','@tests/test_phase_product485.py',
                 '@phase_recency480c.py','@phase_scope467.py','@phase_request_graph402.py'))
    ref = reference('484c',PREVIOUS)
    roles = split(ref)
    validate(doc,ref,roles,doc['seal'])
    n = 0
    checks = {v:('n','h','product_strict','gain_allcost') for v in (*VIEWS,'splits')}
    checks.update(clock=('receipts','early_back','early_faster'),
                  sessions=('n','allcost_minus','strict_same'),timing=(0,))
    for table,cols in checks.items():
        for key in sorted(doc[table])[:3]:
            for col in cols:
                copy = deepcopy(doc)
                copy[table][key][col] += 1
                try:
                    validate(copy,ref,roles,doc['seal'])
                except ValueError:
                    n += 1
                else:
                    raise RuntimeError((table,key,col))
    require(digest(doc)==FP,'aggregate digest')
    # For every position min(open_i,copy_i) <= max(open). Clipping all copy
    # times to this ceiling preserves the threshold exactly, even for ties.
    op,cp = [doc['timing']['r06/'+k][-1] for k in ('open','copy')]
    require(cp>op,'copy maximum')
    print(n,'count alterations rejected. R06 open ceiling and copy maximum, ns:',op,cp)


if __name__=='__main__':
    main()
