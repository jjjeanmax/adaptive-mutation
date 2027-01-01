"""441C. Independent integer calculation of support and max decisions.

No imports from estimation, capture or scoring code. Only approved local
teaching archives and the prior aggregate for a cross-check are read.
No events, actual keys, record identifiers or per-record outputs are emitted.
"""
from collections import Counter, defaultdict, deque
from functools import lru_cache
from hashlib import sha256
from itertools import product
from pathlib import Path
import json
import stat
import sys
import zlib

HERE = Path(__file__).resolve().parent
BASE = Path('F:/claude-checks/review-20261230/lab02')
PINS = {'HARD/r04.z': '8764c9d2e72ce2f94988f762268ec6a2f02cbe950a0c7de858bc7428778a1289',
        'r05.z': '9487ec71ccdb0297f24d81bc0efa96fef1e63a53a3b7e7b400c3c59d4bf8bc27',
        'r06.z': '4ae18e9e31895a4f501101317d4d35c5b650e1b03c0866417d351e890823a62e'}
PHASES = range(6)
PLANS = dict(full=lambda i: False, loss=lambda i:(i+13)%32<4,
             gaps=lambda i:(i+13)%16 in (0,2), alternate=lambda i:(i+13)%2==0)
METHODS = ('fixed','kinf','compatible')


def check(ok):
    if not ok:
        raise ValueError('inconsistent reference, support or decision')


def load(path):
    for p in (*reversed(path.parents),path):
        attrs = getattr(p.lstat(),'st_file_attributes',0)
        check(not attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    return path.read_bytes()


def records(train):
    check(BASE.drive.upper()=='F:')
    for name,pin in PINS.items():
        if train == (name=='r06.z'):
            continue
        data = load(BASE/name)
        check(sha256(data).hexdigest()==pin)
        for rec in json.loads(zlib.decompress(data)):
            if rec['split'] != ('train' if train else 'held_out_test'):
                continue
            lines = ([],[])
            for row in rec['rows']:
                side = ('legit','agent').index(row[5])
                site,verb,_,path,code = row[:5]
                if verb=='POST':
                    op = {'/session':'O','/handoff':'H','/relay':'J'}[path]
                else:
                    check(verb=='GET')
                    if path in ('/','/info'):
                        op = 'G' if site=='registry' else 'D'
                    elif path=='/items' or path.startswith('/items/'):
                        op = 'C'
                    else:
                        op = 'R' if path.startswith('/relay/') else 'X'
                check(code is not None and type(row[6]) is int and row[6] in PHASES)
                check(side or row[6]==0)
                lines[side].append(((site,verb,path),op,code,row[6]))
            yield lines


@lru_cache(None)
def multiplicity(pattern):
    d = len(pattern)
    n = int(not any(pattern))
    for start in range(32):
        n += pattern == tuple((start+i)%32<4 for i in range(d))
    return n


def train_tables():
    # The first table directly enumerates all masks, including isolated gaps.
    # The second independently constructs the 33 histories in the old design.
    compatible,original = defaultdict(Counter),defaultdict(Counter)
    totals = Counter()
    groups = 0
    for lines in records(True):
        groups += 1
        for line in lines:
            history = ()
            for _,op,code,q in line:
                totals[q] += 1
                for hidden in product((False,True),repeat=len(history)):
                    partial = tuple((verb,None if hide else status)
                                    for (verb,status),hide in zip(history,hidden,strict=True))
                    compatible[partial,op][q] += 1
                history = (*history,(op,code))[-3:]
            for r in range(-1,32):
                hist = ()
                for i,(_,op,code,q) in enumerate(line):
                    original[hist,op][q] += 1
                    seen = None if r>=0 and (i+r)%32<4 else code
                    hist = (*hist,(op,seen))[-3:]
    check(groups==72 and sum(totals.values())==37936)
    check(set(original)<=set(compatible))
    for key,c in compatible.items():
        m = multiplicity(tuple(v is None for _,v in key[0]))
        check(all(original.get(key,{}).get(q,0)==m*c[q] for q in PHASES))
    return compatible,original,totals


def lookup():
    compatible,original,totals = train_tables()
    n = sum(totals.values())
    def best(values):
        return max(PHASES,key=values.__getitem__)

    # Separate the scale of the pseudo-count from the change of root prior.
    # The statement below concerns the known table only, not a theorem that
    # root smoothing never matters.
    changed = Counter()
    for row in original.values():
        old = best([n*row[q]+totals[q] for q in PHASES])
        rescaled = best([n*row[q]+33*totals[q] for q in PHASES])
        smoothed = best([(n+6)*row[q]+33*(totals[q]+1) for q in PHASES])
        check(rescaled==smoothed)
        if old!=smoothed:
            changed[old,smoothed] += 1
    print('leader changes from scale only, all existing training keys',sorted(changed.items()))

    @lru_cache(None)
    def predict(key):
        if key not in compatible:
            return (-1,)*3
        c = compatible[key]
        exact = best([n*c[q]+totals[q] for q in PHASES])
        if key not in original:
            return (-1,-1,exact)
        old = original[key]
        fixed = best([n*old[q]+totals[q] for q in PHASES])
        inf = best([(n+6)*old[q]+33*(totals[q]+1) for q in PHASES])
        check(exact==fixed and c[exact]==max(c.values()))
        if fixed!=inf:
            m = multiplicity(tuple(v is None for _,v in key[0]))
            # Check every change of leader by the exact integer margin.
            lhs = (n+6)*m*(c[fixed]-c[inf])
            rhs = 33*(totals[inf]-totals[fixed])
            check(0<lhs<rhs or 0<lhs==rhs and inf<fixed)
        return fixed,inf,exact
    return predict,len(compatible),len(original)


def evaluate(forecast,q):
    hits = tuple(int(answer==q) for answer in forecast)
    losses = tuple(int(answer not in (q,-1)) for answer in forecast)
    return hits,losses


def pair(a,b):
    return tuple(tuple(op(x,y) for x,y in zip(earlier,later,strict=True))
                 for earlier,later,op in zip(a,b,(min,max),strict=True))


def update(dest,point):
    h,e = point
    dest['n'] += 1
    for m,j,k in zip(METHODS,h,e,strict=True):
        dest[m+'_correct'] += j
        dest[m+'_excluded'] += k
    dest['new_excl_kinf'] += e[1] and not e[0]
    dest['restored_kinf'] += e[0] and not e[1]
    dest['new_excl_compatible'] += e[2] and not e[0]
    dest['gain_compatible'] += h[2] and not h[0]


def measure():
    predict,nkeys,oldkeys = lookup()
    print('training keys, existing and additional',oldkeys,nkeys-oldkeys)
    check(sum(multiplicity(mask)>0 for mask in product((False,True),repeat=3))==6)
    by_plan = {tag:defaultdict(Counter) for tag in PLANS}
    newkeys,flips = defaultdict(set),defaultdict(set)
    nr = 0
    for lines in records(False):
        nr += 1
        for tag,hidden in PLANS.items():
            dest = by_plan[tag]
            pending = defaultdict(deque)
            for side,line in enumerate(lines):
                last,hist = None,()
                for i,(route,op,code,q) in enumerate(line):
                    key = (hist,op)
                    forecast = predict(key)
                    chosen = evaluate(forecast,q)
                    switch = last is not None and last!=q
                    names = ['all',f'q{q}']
                    if not side:
                        names.append('routine')
                    elif q==0:
                        names.append('preparation')
                    if switch:
                        names.extend(('switch',f'to_q{q}'))
                    if forecast[0]!=forecast[1]:
                        flips[tag].add(key)
                        names.append('leader_change')
                    if forecast[0]<0 and forecast[2]>=0:
                        newkeys[tag].add(key)
                        names.append('new')
                    for keyname in names:
                        update(dest[keyname],chosen)
                    if not side:
                        pending[route].append((op,chosen))
                    elif pending[route]:
                        earlier,original = pending[route].popleft()
                        check(earlier==op)
                        joint = pair(original,chosen)
                        for keyname in (('pairs','diff',f'pair_q{q}') if q else ('pairs','same')):
                            update(dest[keyname],joint)
                    hist = (*hist,(op,None if hidden(i) else code))[-3:]
                    last = q
    check(nr==216)
    reference = json.loads(load(HERE/'results441b.json'))['groups']
    trial = json.loads(load(HERE/'results441c.json'))['groups']
    for tag,dest in by_plan.items():
        for name,row in dest.items():
            if name=='leader_change':
                continue
            g = trial[tag+'/'+name]
            check(g['n']==row['n'])
            for ref,new in [('fixed','fixed'),('kinf','kinf'),
                            ('compatible','marginal'),('compatible','extend')]:
                for field in ('correct','excluded'):
                    check(g['answers'][new+'_max'][field]==row[ref+'_'+field])
        check(dest['all']['n']==168686 and dest['switch']['n']==2535)
        if tag in ('full','loss'):
            for key,summary in reference.items():
                mode,name = key.split('/')
                if mode!=tag:
                    continue
                actual = dest[name]
                check(actual['n']==summary['n'])
                for model in METHODS[:2]:
                    for kind in ('correct','excluded'):
                        check(actual[model+'_'+kind]==summary['answers'][model+'_max'][kind])
        print(tag,'unique new keys, flipped keys',len(newkeys[tag]),len(flips[tag]))
        groups = list(dest) if '--phases' in sys.argv else (
            'all','switch','to_q0','routine','diff','new','leader_change')
        print('group n fixed(H E) kinf(H E) compatible(H E) newE_kinf restoredE_kinf newE_comp gainH_comp')
        for label in groups:
            row = dest[label]
            print(label,row['n'],*(row[m+'_'+k] for m in METHODS for k in ('correct','excluded')),
                  row['new_excl_kinf'],row['restored_kinf'],row['new_excl_compatible'],row['gain_compatible'])
    return by_plan


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--phases']))
    measure()
