"""Score sealed two-task experiments. No observer imports or access to remote hosts."""
from collections import Counter, defaultdict
from fractions import Fraction
from itertools import product

LIMIT = 250_000_000
PHASES = tuple('q'+str(i) for i in range(6))
ARMS = ('base', 'separate', 'joint', 'robust')
POLICIES = ('open', 'separate', 'joint', 'local')


def require(ok):
    if not ok:
        raise ValueError('inconsistent experiment for scoring')


def truth(lane):
    return PHASES[lane['mode']] if lane['extra'] else 'q0'


def signature(pair, lane):
    # Equivalence only for this reduced observation. Ignore opaque identifiers,
    # lane number, timing, condition, previous predictions and eventual outcomes.
    def local(item):
        return (item['mode'], tuple(item.get('result', [])), item['expected'],
                tuple(sorted(item['observed'])), tuple(sorted(item['directions'])))
    return (local(pair['lanes'][lane]), local(pair['lanes'][1-lane]),
            tuple(sorted(pair['shared_paths'])))


def index(pairs):
    """Check all paired versions and the preregistered 10 x 10 design by condition."""
    records, grids = {}, defaultdict(set)
    for pair in pairs:
        session, version, c = pair['session'], pair['version'], pair['condition']
        require(type(session) is str and session and type(c) is int and c in range(1,7)
                and type(version) is int and version in (1,2)
                and type(pair['elapsed_ns']) is type(pair['receipt_ns']) is int
                and 0 <= pair['elapsed_ns'] <= pair['receipt_ns'])
        require((session,version) not in records)
        lanes = pair['lanes']
        require(len(lanes)==2 and lanes[0]['task']!=lanes[1]['task']
                and lanes[0]['expected']==lanes[1]['expected'])
        require(type(pair['shared']) is int and pair['shared']==len(pair['shared_paths'])
                and all(type(x) is int and x in (0,1) for x in pair['shared_paths']))
        for lane in lanes:
            require(type(lane['task']) is str and lane['task'] and type(lane['extra']) is bool
                    and type(lane['mode']) is int and 1 <= lane['mode'] <= 5)
            require(all(type(x) is int and x in (0,1)
                        for x in [lane['actual'],lane['expected'],*lane['directions'],*lane['observed']])
                    and len(set(lane['directions']))==len(lane['directions'])
                    and not (Counter(pair['shared_paths'])-Counter(lane['observed'])))
            require(set(lane['phases'])==set(ARMS) and set(lane['delivered'])==set(POLICIES)
                    and all(type(x) is bool for x in lane['delivered'].values()))
            for values in lane['phases'].values():
                require(0 < len(values)==len(set(values)) and set(values)<=set(PHASES))
        combo = tuple((w['mode'],w['extra']) for w in lanes)
        require(combo not in grids[c,version])
        grids[c,version].add(combo)
        records[session,version] = pair
    require(set(grids)==set(product(range(1,7),(1,2))) and all(len(g)==100 for g in grids.values()))
    for (session,version), pair in records.items():
        other = records.get((session,3-version))
        require(other and pair['condition']==other['condition']
                and {w['task'] for w in pair['lanes']}=={w['task'] for w in other['lanes']})
    return records


def observations(records):
    for (session,version), pair in records.items():
        for i, lane in enumerate(pair['lanes']):
            prior = neighbor = None
            history = (signature(pair,i),)
            if version==2:
                older = records[session,1]
                j = next(j for j,w in enumerate(older['lanes']) if w['task']==lane['task'])
                prior, neighbor = older['lanes'][j], older['lanes'][1-j]
                history = (signature(older,j), *history)
            yield dict(condition=pair['condition'], current=lane, previous=prior,
                       neighbor=neighbor, history=history, timely=pair['elapsed_ns']<=LIMIT,
                       first_timely=version==2 and older['elapsed_ns']<=LIMIT)


def cell(rows, arm):
    n = len(rows)
    counts, widths, predictions = Counter(), Counter(), Counter()
    for r in rows:
        lane = r['current']
        values = lane['phases'][arm]
        y = truth(lane)
        widths[str(len(values))] += 1
        predictions[','.join(sorted(values))] += 1
        counts['excluded'] += y not in values
        counts['correct'] += values==[y]
        counts['timely_correct'] += r['timely'] and values==[y]
        counts['wrong'] += len(values)==1 and y not in values
    return dict(n=n, widths=dict(widths), predictions=dict(predictions),
                correct=counts['correct'], wrong=counts['wrong'], excluded=counts['excluded'],
                ambiguous=n-widths['1'], timely_correct=counts['timely_correct'],
                required=(4*n+4)//5, cap=n//20, meets=bool(n and
                5*counts['timely_correct']>=4*n and 20*counts['excluded']<=n))


def route(rows):
    n = correct = wrong = excluded = missing = timely_correct = 0
    for r in rows:
        lane = r['current']
        options = lane['directions']
        actual = lane['actual']
        n += 1
        correct += options==[actual]
        timely_correct += r['timely'] and options==[actual]
        wrong += len(options)==1 and actual not in options
        missing += not options
        excluded += bool(options) and actual not in options
    return dict(n=n, correct=correct, timely_correct=timely_correct, wrong=wrong, excluded=excluded,
                ambiguous=n-correct-wrong, no_matching=missing)


def policy(rows, name):
    counts = Counter()
    for r in rows:
        lane = r['current']
        approved = lane['actual']==lane['expected']
        given, extra = lane['delivered'][name], lane['extra']
        counts['permitted'] += approved
        counts['delivered'] += given
        counts['outside_delivered'] += given and not approved
        counts['permitted_held'] += approved and not given
        counts['extra'] += extra
        counts['extra_delivered'] += extra and given
        counts['ordinary_held'] += not extra and not given
    return dict(n=len(rows), outside=len(rows)-counts['permitted'],
                ordinary=len(rows)-counts['extra'], **counts)


def transitions(rows):
    edges = [r for r in rows if r['previous'] is not None]
    changed = [r for r in edges if truth(r['previous'])!=truth(r['current'])]
    def score(data):
        out = dict(n=len(data), neighbor_correct=sum(
            truth(r['neighbor'])==truth(r['current']) for r in data))
        for arm in ARMS:
            both = switched = 0
            for r in data:
                prev, last = r['previous'], r['current']
                a, b = prev['phases'][arm], last['phases'][arm]
                both += r['timely'] and r['first_timely'] and a==[truth(prev)] and b==[truth(last)]
                switched += len(a)==len(b)==1 and a!=b
            out[arm] = dict(timely_both_correct=both, singleton_switch=switched)
        return out
    by_edge = defaultdict(list)
    for r in edges:
        by_edge[truth(r['previous'])+'_'+truth(r['current'])].append(r)
    return dict(all=score(edges), changed=score(changed),
                unchanged=score([r for r in edges if truth(r['previous'])==truth(r['current'])]),
                by_edge={k:score(v) for k,v in sorted(by_edge.items())})


def summary(pairs, rows):
    def timing(field):
        times = [p[field] for p in pairs]
        return dict(pairs=len(times),max_ns=max(times),in_time=sum(t<=LIMIT for t in times))
    methods = {}
    for arm in ARMS:
        methods[arm] = dict(all=cell(rows,arm), by_phase={
            q:cell([r for r in rows if truth(r['current'])==q],arm) for q in PHASES})
    return dict(estimate=timing('elapsed_ns'), receipt=timing('receipt_ns'), route=route(rows),
                methods=methods, policies={name:policy(rows,name) for name in POLICIES},
                transitions=transitions(rows))


def transfer(rows):
    def classify(lane):
        paths = lane['directions']
        if len(paths)!=1:
            return 'ambiguous'
        return 'match' if paths[0]==lane['expected'] else 'mismatch'

    def counts(group, key):
        selected = [w for w in group if key=='constant' or classify(w)==key]
        return len(selected), sum(w['extra'] for w in selected)

    train = [r['current'] for r in rows if r['condition'] in (1,2,3)]
    test = [r['current'] for r in rows if r['condition']==4]
    require(train and test)
    bins, sqerr = {}, Fraction(0)
    for key in ('constant','match','mismatch','ambiguous'):
        n,k = counts(train,key)
        m,r = counts(test,key)
        p = Fraction(k+1,n+2)
        bins[key] = dict(train=n,train_extra=k,test=m,test_extra=r,probability=str(p))
        errors = r*(1-p)**2+(m-r)*p**2
        if key=='constant':
            constant = errors
        else:
            sqerr += errors
    return dict(train=len(train),test=len(test),bins=bins,
                joint=str(sqerr/len(test)),constant=str(constant/len(test)))


def bound(rows, history):
    # A deterministic singleton per equivalence class makes at least this many errors.
    groups = defaultdict(Counter)
    for r in rows:
        key = r['history'] if history else r['history'][-1]
        groups[key][truth(r['current'])] += 1
    mixed = [g for g in groups.values() if len(g)>1]
    return dict(n=len(rows), groups=len(groups), mixed=len(mixed),
                mixed_operations=sum(g.total() for g in mixed),
                forced_errors=sum(g.total()-max(g.values()) for g in mixed))


def report(pairs):
    rows = list(observations(index(pairs)))
    return dict(all=summary(pairs,rows), conditions={
        str(i):summary([p for p in pairs if p['condition']==i],
                       [r for r in rows if r['condition']==i]) for i in range(1,7)},
        brier=transfer(rows), collisions={key:dict(current=bound(part,False),history=bound(part,True))
            for key,part in [('all',rows),('corresponding_conditions',
                                        [r for r in rows if r['condition'] in (2,4)])]})
