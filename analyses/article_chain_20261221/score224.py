"""Join the two immutable pre-outcome forecasts to the historical labels."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture224b as sealed
from capture224b import HERE, a, c, check, verify_or_write
import score222 as earlier
import reference_order146 as order

LOCK = 'c7844a567b92bd08b80d7751eaa7ea8618174ab9ecb79557b19a90e3cc7afa12'
METHODS = c.METHODS+sealed.METHODS
STATS = ('n','correct','excluded','ambiguous','wrong')
DEST = HERE/'score224.json'


def accepted(cell):
    n = cell['n']
    return n>0 and 5*cell['correct']>=4*n and 20*cell['excluded']<=n


def jobs():
    previous,model = sealed.sealed()
    d = json.loads(sealed.SEAL.read_bytes())
    check(verify_or_write(sealed.SEAL,d,False)==LOCK and d['methods']==list(sealed.METHODS))
    check(d['raw']==sealed.RAW and d['model']==sealed.MODEL and d['corporate'] is None)
    check(d['script']==a.c.digest(Path(sealed.__file__)) and set(previous)==set(d['jobs']))
    for key,job in previous.items():
        rows = c.decode(job)
        extra = sealed.decode(d['jobs'][key])
        check(extra==list(sealed.convert(rows,model)))
        yield key,[(*one[:-1],*more[:3],one[-1],more[-1]) for one,more in zip(rows,extra,strict=True)]


def ordinary(rec):
    refs = list(earlier.prev.reference(rec))
    pairs = list(earlier.paired(refs,list(earlier.observations(rec))))
    return [(y,onset=='strict',False,None) for _,y,_,onset,_ in refs],pairs


def linked(rec):
    prior = c.linked.prior
    refs = prior.reference(rec)
    pairs,first = prior.groups(refs)
    results = []
    for i,(ref,tag) in enumerate(zip(refs,order.ordering(rec),strict=True)):
        check((tag!='apart')==(ref[2]=='agent' and ref[5]))
        results.append((ref[3],i in first,tag!='apart',ref[4] if tag=='before' else ref[3]))
    return results,[(q,l,r) for q,l,r,_ in pairs]


def grade(refs,pairs,rows):
    # Aggregate the repeated cells before expanding the metric table.
    tally = Counter()
    cells = defaultdict(Counter)
    for (q,first,edge,alt),row in zip(refs,rows,strict=True):
        check(len(row)==len(METHODS)+2)
        tally[q,first,edge,alt,row] += 1
    for (q,first,edge,alt,row),n in tally.items():
        if q is None:
            for j,name in enumerate(METHODS):
                cells[name+'/unresolved']['n'] += n
                cells[name+'/unresolved']['single'] += n*int(row[j].bit_count()==1)
            continue
        seen = c.SEEN[row[-2]]
        target = 1<<q
        agree = row[6]
        expanded = row[8]
        check(agree&expanded==agree and agree&row[7]==agree)
        diag = cells['diagnostic']
        diag['n'] += n
        diag['no_support'] += n*int(not row[7]&target)
        diag['unseen_triple'] += n*int(not row[-1])
        diag['unseen_wrong'] += n*int(not row[-1] and not expanded&target)
        diag['added'] += n*int(expanded!=agree)
        diag['restored'] += n*int(not agree&target and bool(expanded&target))
        diag['lost_single'] += n*int(agree==target and expanded!=target)
        diag['disagree'] += n*int(row[2]!=row[4])
        diag['order_gain'] += n*int(row[2]==target and row[4]!=target)
        diag['order_loss'] += n*int(row[4]==target and row[2]!=target)
        for j,name in enumerate(METHODS):
            mask = row[j]
            bad = int(not mask&target)
            right = int(mask==target)
            multi = int(mask.bit_count()>1)
            before = row[j%2 if j<6 else 0]
            tags = ['all',f'q{q}',seen]
            if first:
                tags.append(f'first_q{q}')
            if edge:
                tags.append(f'edge_q{q}')
            for field in tags:
                cell = cells[name+'/'+field]
                cell['n'] += n
                cell['correct'] += n*right
                cell['excluded'] += n*bad
                cell['wrong'] += n*(1-multi-right)
                cell['ambiguous'] += n*multi
                cell['gain'] += n*int(right and before!=target)
                cell['loss'] += n*int(not right and before==target)
            if alt is not None:
                cell = cells[name+f'/reconstructed_q{alt}']
                cell['n'] += n
                cell['correct'] += n*int(mask==1<<alt)
                cell['excluded'] += n*int(not mask&(1<<alt))
    for q,left,right in pairs:
        check(refs[left][0]==0 and refs[right][0]==q)
        for j,name in enumerate(METHODS):
            x,y = rows[left][j],rows[right][j]
            cells[name+f'/same_q{q}'].update(n=1,both=int(x==1 and y==1<<q),
                routine_excluded=int(not x&1),target_excluded=int(not y&(1<<q)))
    return cells

def audit(folder,root):
    order.provenance(root)
    outputs = dict(jobs())
    stats = defaultdict(Counter)
    runs = defaultdict(Counter)
    decisions = defaultdict(list)
    for part in (*a.PARTS,'r08b'):
        bound = part=='r08b'
        old = json.loads((HERE/('score222c.json' if bound else 'score222.json')).read_bytes())
        records = c.linked.f.m.source(root) if bound else a.source(folder,part)
        modes = c.linked.MODES if bound else c.f.p.MODES
        for i,rec in enumerate(records):
            refs,pairs = linked(rec) if bound else ordinary(rec)
            for mode in modes:
                key = f'{part}/{mode}/'
                block = grade(refs,pairs,outputs.pop(f'{part}/{i}/{mode}'))
                for name,cell in block.items():
                    stats[key+name].update(cell)
                    if '/q' in name or '/first_q' in name or name.endswith('/all'):
                        n = cell['n']
                        check(n==cell['correct']+cell['wrong']+cell['ambiguous'])
                        runs[key+name].update(n=1,passing=int(accepted(cell)),
                                              any_exclusion=int(cell['excluded']>0))
        for mode in modes:
            key = f'{part}/{mode}/'
            for name in METHODS:
                prefix = key+name+'/'
                n = stats[prefix+'all']['n']
                check(n==sum(stats[prefix+tag]['n'] for tag in c.SEEN))
                check(n+stats[prefix+'unresolved']['n']==(6088 if bound else a.N[part]))
                for q in range(6):
                    cell = stats[prefix+f'q{q}']
                    check(cell['n']>0)
                    failed = decisions[prefix[:-1]]
                    if not accepted(cell):
                        failed.append(q)
                    if name.startswith('base_'):
                        cut = name.split('_')[1]
                        prev = f'{mode}/kind_linked_{cut}' if bound else key+cut
                        baseline = old['rows'][prev+f'/q{q}']
                        check(all(baseline[k]==cell[k] for k in STATS))
        print(part,flush=True)
    check(not outputs)
    return dict(rows=stats,runs=runs,failed=dict(decisions),lock=LOCK,
                script=a.c.digest(Path(__file__)),corporate=None,timely=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    result = audit(Path(sys.argv[1]),Path(sys.argv[2]))
    print(verify_or_write(DEST,result,len(sys.argv)==4))
