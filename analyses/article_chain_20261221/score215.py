"""Audit paired numerical operations sealed before scoring. No incident labels."""
from collections import Counter, defaultdict
from itertools import product
from statistics import median
import sys
import live215 as run
from live215 import HERE, check, digest, p, t, LIMIT, Work, Contract, Grid, Dependence

PIN = 'a74f70610e24b322cef0a4c13a679141eb6cad34255c57b4755332a96d92ba66'
UNKNOWN = [-1,-1,None,63]


def oracle(rule, v):
    rows = [i//4 for i in range(16)]
    cols = [i%4 for i in range(16)]
    if rule == 1:
        return cols
    if rule == 2:
        return list(map(min,rows,cols))
    if rule == 3:
        return list(map(max,rows,cols))
    if rule == 4:
        k = 4*((v+1)%4)+(v+2)%4
        rows[k] = cols[k]
    return rows


def faults(ctr, spec, grid, cut, start, second, v, arrived, sampled, baseline, decision):
    a = Work(*spec[0])
    b = Work(*second)
    c = Contract(a,*spec[1:3],tuple(spec[3]),*spec[4:])
    g = Grid(a,*grid[1:3],tuple(grid[3]),grid[4])

    def change(idx):
        m = list(g.cells)
        m[idx] = (m[idx]+1)%4
        return g._replace(cells=tuple(m))

    for name, value in [('original',g),('lost',None),('late',g._replace(received=cut)),
                        ('version',g._replace(first=a._replace(version=2))),
                        ('partial',g._replace(cells=g.cells[:-1])),
                        ('diagonal',change(5*v)),('off_path',change(4*v+(v+1)%4)),
                        ('withdrawn',g),('replay',g)]:
        obj = Dependence(c,value,start,cut,verified=True)
        args = (a,b,v,v,arrived,sampled,baseline)
        if name == 'replay':
            obj.take(*args,current=True)
        out = list(obj.take(*args,current=name!='withdrawn'))
        d = ctr[name]
        d['n'] += 1
        d['unknown'] += (out==UNKNOWN)
        d['dependency_changed'] += int(out!=UNKNOWN and out[0]!=decision[0])
        d['agreement_changed'] += int(out!=UNKNOWN and out[2]!=decision[2])
        d['any_change'] += int(out!=UNKNOWN and out[:3]!=decision[:3])
        if name=='original':
            check(out==decision)


def audit(observed, ledger, reference):
    check(len(observed)==len(reference)==320 and len(ledger)==640)
    check(Counter(map(tuple,reference))==Counter(product((0,1),(1,4096),range(4),
                                                        (0,1),range(5),(0,1))))
    check(reference==[list(row) for row in run.design()])
    counts = defaultdict(Counter)
    fault = defaultdict(Counter)
    ns = defaultdict(list)
    cells = defaultdict(Counter)
    last = paid = more = 0
    for j,(d,n,v,order,rule,other) in enumerate(reference):
        x,pair = observed[j]
        check(x==v and len(pair)==2)
        for k,arm in enumerate((j%2,1-j%2)):
            start,proof,base,left,mask,decision,dispatched,right,used,result = pair[arm]
            jj,aa,stamp,total,extra = ledger[2*j+k]
            check((jj,aa)==(j,arm))
            scope = ['s'+str(j//2),'job'+str(j),1]
            check(left[0]==scope+['a',d,(v+3)%4] and left[1]==v)
            check(right[0]==scope+['b',1-d,v])
            page = 100000*(2-d)+10000*v
            check(right[1]==n*page+n*(n-1)//2 and result==v+right[1])
            check(total-paid==result and extra-more==other*result)
            check(last<=start<=left[2]<=left[3]<=left[4]<=dispatched)
            check(dispatched<=right[2]<=right[3]<=right[4]<=used<=stamp)
            last,paid,more = stamp,total,extra
            check(base==63 and mask==3)
            if not arm:
                check(proof is None and decision is None)
        control,measured = pair
        start,proof,base,left,mask,decision,dispatched,right,used,result = measured
        spec,grid,cut,ready = proof
        sample,answer,emitted = decision
        check(spec[:3]==grid[:3]==[left[0],'b',1-d])
        check(spec[3]==oracle(order,v) and grid[3]==oracle(rule,v))
        check(start<=spec[4]<=grid[4]<=cut<=ready<=left[2] and spec[5]==start+LIMIT)
        check(left[4]<=sample<=emitted<=dispatched)
        expect = (1,2,3,3,3)[rule]
        local = int(any(grid[3][i*4+v]!=v for i in range(4)))
        local += 2*int(any(grid[3][4*v+i]!=v for i in range(4)))
        check((rule==order)==(grid[3]==spec[3]))
        expected = [expect,local,rule==order,mask]
        known = answer!=UNKNOWN
        check(not known or (grid[4]<cut and left[4]<sample<spec[5]))
        check(not known or (type(answer[2]) is bool and answer[3]==mask))
        faults(fault,spec,grid,cut,start,right[0],v,left[4],sample,mask,answer)
        elapsed = emitted-start
        after = emitted-left[4]
        from_start = elapsed<control[8]-control[0]
        from_left = after<control[8]-control[3][4]
        timely = emitted<dispatched and emitted<used and max(elapsed,after)<LIMIT
        good = answer==expected
        single = known and answer[1]==expect
        for group in ('all','rows_'+str(n),'selector_'+str(rule)):
            c = counts[group]
            c['n'] += 1
            c['known'] += known
            c['grid_correct'] += good
            c['grid_wrong'] += known and not good
            c['local_correct'] += single
            c['same_as_task'] += known and answer[2]
            c['q0_q1'] += answer[3]==3
            c['false_q1_if_uses_answer'] += known and bool(answer[0]&2)
            c['false_q1_if_mismatch'] += known and not answer[2]
            c['tied_dispatch'] += emitted==dispatched
            c['before_service'] += emitted<right[2]
            c['before_use'] += emitted<used
            c['before_limit'] += elapsed<LIMIT
            c['timely'] += good and timely
            c['local_timely'] += single and timely
            c['timely_pair_start'] += good and timely and from_start
            c['timely_pair_return'] += good and timely and from_left
            c['timely_both'] += good and timely and from_start and from_left
            for origin, offset, delta in [('start',control[0],elapsed),
                                          ('return',control[3][4],after)]:
                span = control[6]-offset
                c['faster_dispatch_'+origin] += good and delta<span
                c['tie_dispatch_'+origin] += delta==span
                c['timely_dispatch_'+origin] += good and timely and delta<span
            c['timely_both_dispatch'] += (good and timely and elapsed<control[6]-control[0]
                                          and after<control[6]-control[3][4])
            c['tie_pair_start'] += elapsed==control[8]-control[0]
            c['tie_pair_return'] += after==control[8]-control[3][4]
        ns['task_to_estimate'].append(elapsed)
        ns['return_to_estimate'].append(after)
        ns['estimate_to_dispatch'].append(dispatched-emitted)
        ns['control_use'].append(control[8]-control[0])
        ns['measured_use'].append(used-start)
        # Exclude identifiers, clock readings and all post-decision fields.
        key = (d,n,v,tuple(spec[3]),tuple(grid[3]),left[1],right[0][-1],base,mask,tuple(answer))
        cells[key][other] += 1
    passed = all(counts['rows_'+str(n)]['timely']>=128 and
                 counts['rows_'+str(n)]['grid_wrong']<=8 for n in (1,4096))
    return dict(raw=PIN,counts=counts, fault_replay=fault,
                use=dict(groups=len(cells),opposed=sum(bool(m[0] and m[1]) for m in cells.values()),
                         deterministic_ceiling=sum(max(m.values()) for m in cells.values()),
                         executions=len(ledger),primary_total=paid,additional_total=more),
                ns={k:dict(min=min(v),median=median(v),max=max(v)) for k,v in ns.items()},
                diagnostic_only_passed=passed, incident_accuracy=None, independent_incidents=None)


def report():
    check(digest(HERE/'live215.json')==PIN)
    doc = p.c.read('live215')
    check(doc['pins']==run.pins())
    return audit(*(t.unpack(doc[name]) for name in ('observed','ledger','reference')))


if __name__=='__main__':
    t.save('score215',report(),sys.argv[1:])
