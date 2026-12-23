"""Paired educational observations. Two references, no pooled success measure.

C/E/U = correct singleton / reference excluded / unresolved (including expiry).
The earlier rule is scored at its own endpoint. Each version shares a delivery.
"""
from collections import Counter

from config41 import AGE, PHASES, OLD, EXTRA, MODES


RULES = ('previous', 'demand', 'agreement')
CLOCKS = ('previous_age', 'issue', 'receipt', 'age')
CELLS = ('both', 'supplier_only', 'consumer_only', 'neither')
FLAGS = ('same', 'different', 'equal', 'unequal', 'aligned', 'misaligned')


def _validate(rows):
    if not rows or len(rows) % 4:
        raise ValueError('incomplete paired session')
    for start in range(0,len(rows),4):
        session = rows[start:start+4]
        a,b,c,d = [r['key'] for r in session]
        if (any(len(k)!=5 for k in (a,b,c,d)) or a[:2]!=b[:2] or a[2]==b[2]
                or a[:3]!=c[:3] or b[:3]!=d[:3] or len({a[3],b[3],c[3],d[3]})!=4
                or [a[4],b[4],c[4],d[4]]!=['1','1','2','2']
                or len({r['mode'] for r in session})!=1):
            raise ValueError('misaligned task versions')
    for r in rows:
        if (r['mode'] not in MODES or type(r['op']) is not int or r['op'] not in range(1,6)
                or any(r[k] not in ('q0','q'+str(r['op'])) for k in ('q','use'))
                or any(type(r[k]) is not bool for k in ('aligned','same','equal'))):
            raise ValueError('bad condition or reference')
        times = [r[k] for k in CLOCKS]
        if any(type(n) is not int or n<0 for n in times) or times!=sorted(times):
            raise ValueError('invalid endpoint order')
        for rule in RULES:
            roles = r['answers'][rule]
            age = r['previous_age'] if rule=='previous' else r['age']
            if (not isinstance(roles,list) or not roles or len(set(roles))!=len(roles)
                    or not set(roles)<=set(PHASES) or (age>=AGE and set(roles)!=set(PHASES))):
                raise ValueError('invalid or unexpired stale answer')


def _timing(values):
    data = sorted(values)
    n = len(data)
    result = dict(n=n,late=sum(v>=AGE for v in data),max=data[-1] if n else None)
    for p in (50,95,99):
        result['p'+str(p)] = data[(n*p-1)//100] if n else None
    return result


def _cell(r):
    # Cross the two post-operation references. Initial agreement is a separate flag.
    return CELLS[2*(r['q']!='q0')+(r['use']!='q0')]


def _transitions(rows, ref, indices):
    changes = Counter(all=0,confirmed=0,nonzero=0,both=0)
    by_mode,by_pair = {},{}
    for i,a in enumerate(rows):
        if i%4>=2:
            continue
        b = rows[i+2]
        if a[ref]==b[ref]:
            continue
        hit = int(indices[i]==indices[i+2]==0)
        changes['all'] += 1
        changes['confirmed'] += hit
        if 'q0' not in (a[ref],b[ref]):
            changes['nonzero'] += 1
            changes['both'] += hit
            for table,k in ((by_mode,a['mode']),(by_pair,a[ref]+'->'+b[ref])):
                item = table.setdefault(k,[0,0])
                item[0] += hit
                item[1] += 1
    return dict(changes=dict(changes),by_mode=by_mode,by_pair=by_pair,
                passed=bool(changes['nonzero'] and 5*changes['both']>=4*changes['nonzero']))


def _score(rows,modes,ref):
    labels = ('total',*PHASES,*modes,*FLAGS,*CELLS)
    report = {'paired':{rule:{} for rule in RULES[1:]}}
    indices = {}
    for rule in RULES:
        counts = {k:[0,0,0] for k in labels}
        confusion = {q:dict.fromkeys((*PHASES,'set'),0) for q in PHASES}
        indices[rule] = outcomes = []
        for i,r in enumerate(rows):
            q,roles = r[ref],r['answers'][rule]
            outcome = 0 if roles==[q] else 1 if q not in roles else 2
            outcomes.append(outcome)
            confusion[q][roles[0] if len(roles)==1 else 'set'] += 1
            strata = ('total',r['mode'],_cell(r),'same' if r['same'] else 'different',
                      'equal' if r['equal'] else 'unequal','aligned' if r['aligned'] else 'misaligned')
            counts[q][outcome] += 1
            for label in strata:
                counts[label][outcome] += 1
                counts.setdefault(label+'_'+q,[0,0,0])[outcome] += 1
                if rule!='previous':
                    table = report['paired'][rule].setdefault(label,[[0]*3 for _ in range(3)])
                    table[indices['previous'][i]][outcome] += 1
        passing = {k for k,(c,e,u) in counts.items() if c+e+u and 5*c>=4*(c+e+u) and 20*e<=c+e+u}
        phases = [q for q in PHASES if q in passing]
        conditions = [m for m in modes if all(m+'_'+q in passing for q in PHASES)]
        transitions = _transitions(rows,ref,outcomes)
        good = len(phases)==len(PHASES) and len(conditions)==len(modes)
        report[rule] = dict(counts=counts,confusion=confusion,passed_phases=phases,
                            passed_modes=conditions,transitions=transitions,
                            passed=good and transitions['passed'])
    return report


def _group(rows,modes):
    items = [r for r in rows if r['mode'] in modes]
    timing = {k:_timing(r[k] for r in items) for k in CLOCKS}
    timing['added'] = _timing(r['age']-r['previous_age'] for r in items)
    timing['new_late'] = sum(r['previous_age']<AGE<=r['age'] for r in items)
    cells = Counter(dict.fromkeys(CELLS,0))
    cells.update(_cell(r) for r in items)
    return dict(operations=len(items),sessions=len(items)//4,timing=timing,cells=dict(cells),
                q=_score(items,modes,'q'),use=_score(items,modes,'use'))


def summary(rows):
    """After archive and schedule checks, report each stratum with its own gates."""
    _validate(rows)
    return {k:_group(rows,modes) for k,modes in [('old',OLD),('extra',EXTRA),('full',MODES)]}
