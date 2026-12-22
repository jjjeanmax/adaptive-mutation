"""Retrospective ceilings for a specified set of inputs. Never a deployable policy."""
from collections import Counter, defaultdict

from audit import INDEX, archive, check, inspect
from workflow_phase_review.task_live_object import mechanism


def observation(row, marker=False):
    report = row['report']
    q = mechanism(row['key'][3],report['work'])
    # Keep even partial responses, including which trial went missing.
    evidence = tuple(tuple(p[:3]) for p in report['samples'])
    key = (q,evidence,row['order']['delegated'])
    return key+(row['mark'],) if marker else key


def groups(node, marker=False, modes=None):
    data,*tables = archive(node)
    seen = set()
    cells = defaultdict(Counter)
    for spec,logs,refs,receipts in data:
        keys = [observation(r,marker) for frame in logs for r in frame['rows']]
        rows = list(inspect(spec,logs,refs,receipts,*tables,seen))
        for key,row in zip(keys,rows,strict=True):
            if modes is None or row['mode'] in modes:
                cells[key][row['truth']] += 1
    return cells


def limits(cells):
    """Max correct when a deterministic function may report one role or keep both.

    The first ceiling ignores errors. The second keeps each true role excluded
    in at most floor(N_role/20) records. No timing constraint is applied here.
    """
    totals = Counter()
    partitions = defaultdict(list)
    for (q,*_),counts in cells.items():
        check(q!='q0' and set(counts)<={'q0',q} and all(type(n) is int and n>0
              for n in counts.values()) and counts,'role support')
        partitions[q].append((counts.get('q0',0),counts.get(q,0)))
        totals.update(counts)
    # Within each mechanism, track costs to q0 and q separately.
    cap0 = totals['q0']//20
    global_best = {0:0}
    for q,items in partitions.items():
        best = {(0,0):0}
        for a,b in items:
            new = best.copy()  # return both
            for (i,j),score in best.items():
                if i+a<=cap0:  # output q
                    new[i+a,j] = max(new.get((i+a,j),0),score+b)
                if j+b<=totals[q]//20:  # output q0
                    new[i,j+b] = max(new.get((i,j+b),0),score+a)
            best = new
        local = Counter()
        for (i,j),score in best.items():
            local[i] = max(local[i],score)
        merged = Counter()
        for i,s in global_best.items():
            for k,t in local.items():
                if i+k<=cap0:
                    merged[i+k] = max(merged[i+k],s+t)
        global_best = merged
    return totals.total(),len(cells),sum(max(v.values()) for v in cells.values()),max(global_best.values())


if __name__=='__main__':
    for node in INDEX:
        print(node)
        for marker in (False,True):
            for modes in (None,('delegate','wrong'),('same',)):
                print(marker,modes,limits(groups(node,marker,modes)))
