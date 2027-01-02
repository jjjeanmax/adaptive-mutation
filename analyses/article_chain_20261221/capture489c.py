"""Synthetic carry-over between jobs in an existing session, no raw export."""
from collections import Counter, defaultdict
from itertools import islice, product
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture485c import inputs, old, require, commit, seal_digest, load

SEAL, FILE = 'seal489c.json', 'results489c.json'
ARCHIVES = {'r04': 24, 'r05': 36, 'r06': 216}
PLANS = ('full', '4/32')
METHODS = ('base', 'mixed', 'local', 'profile', 'direct')
WINDOWS = ('first', 'first8', 'rest', 'all')
WIDTH = len(METHODS)
LIMIT = 32


def forecast(predict, models, prefix, line, plan, shift):
    head = line[:LIMIT]
    m = len(prefix)
    stream = prefix + head
    offset = (shift - m) % 32
    raw = predict(stream, plan, offset, models)
    require(len(raw) == WIDTH * len(stream))
    for i in range(len(stream)):
        seen = old.visible(plan, i, offset)
        if i >= m:
            require(seen == old.visible(plan, i-m, shift))
        require(all(0 <= v < 64 and bool(v) == seen for v in raw[i*WIDTH:(i+1)*WIDTH]))
    # Prefix checks change the current code AND remove all later positions.
    # Use only already supported response codes for the deliberate perturbation.
    for n in sorted({1, min(8, len(head)), len(head)}):
        i = m + n - 1
        op, k = stream[i]
        shorter = stream[:i] + [(op, 401 if k == 200 else 200)]
        require(predict(shorter, plan, offset, models) == raw[:(i+1)*WIDTH])
    return raw[m*WIDTH:].hex()


def capture(smoke):
    import capture489a as main
    require(tuple(main.METHODS) == METHODS)
    models, meta = main.fit()
    docs, pins, prior = [], [], []
    for src, kind, miss, shift, lines in islice(inputs(False), 3 if smoke else None):
        require(len(lines) == 2 and lines[0] and bool(lines[1]) == (kind == 'paired'))
        out, used = [], []
        for side, line in enumerate(lines):
            if not line:
                continue
            prefix = lines[1-side][-LIMIT:]
            used.append((prefix, line[:LIMIT]))
            arms = {}
            for plan in PLANS:
                reset, joined = (forecast(main.predict, models, history, line, plan, shift)
                                 for history in ([], prefix))
                require(prefix or reset == joined)
                arms[plan] = (reset, joined)
            out.append((len(prefix), arms))
        doc = (src, kind, miss, shift, out)
        docs.append(doc)
        prior.append(seal_digest(doc))
        pins.append(seal_digest((doc,used)))
    require(len(docs) == (3 if smoke else sum(ARCHIVES.values())))
    return docs, pins, prior, meta


def sections(kind, side, q):
    if kind == 'single':
        return ('single',)
    if not side:
        require(q == 0)
        return ('paired', 'routine', 'q0')
    return ('paired','agent','incident' if q else 'preparation',f'q{q}')


def stats(reset, joined, target):
    a = int(reset == target)
    b = int(joined == target)
    c = int(bool(reset) and not reset & target)
    d = int(bool(joined) and not joined & target)
    require(bool(reset) == bool(joined))
    return dict(n=1, missing=int(not reset), reset_h=a, joined_h=b, reset_e=c, joined_e=d,
                reset_set=int(bool(reset))-a-c, joined_set=int(bool(joined))-b-d,
                gain=int(b>a), loss=int(b<a), harm=int(d>c), fixed=int(d<c),
                changed=int(reset!=joined))


def record(counts, path, by_q):
    results = [all(5*r[mode+'_h'] >= 4*r['n'] and 20*r[mode+'_e'] <= r['n']
                   for r in by_q.values()) for mode in ('reset','joined')]
    base, joined = results
    counts[path].update(n=1, reset=int(base), joined=int(joined),
                        gained_pass=int(joined and not base), lost_pass=int(base and not joined))
    for col in ('harm','fixed','gain','loss','changed'):
        counts[path][col] += int(any(r[col] for r in by_q.values()))


def score(docs, prior):
    data, blocks, design = defaultdict(Counter), defaultdict(Counter), defaultdict(Counter)
    facts = islice(inputs(True),len(docs))
    for doc, pin, case in zip(docs, prior, facts, strict=True):
        src, kind, miss, shift, lines = case
        require(doc[:4] == case[:4] and seal_digest(doc) == pin)
        design[src].update(n=1, unbound=miss, **{kind:1})
        require(len(doc[4]) == (2 if kind == 'paired' else 1))
        for side, (size, arms) in enumerate(doc[4]):
            head = lines[side][:LIMIT]
            require(head and size == min(len(lines[1-side]), LIMIT))
            lane = 'single' if kind == 'single' else 'agent' if side else 'routine'
            design[src].update(lines=1, prefix=size, targets=len(head),
                               short_prefix=int(0<size<LIMIT), short_target=int(len(head)<LIMIT))
            for plan in PLANS:
                left, right = map(bytes.fromhex, arms[plan])
                require(len(left) == len(right) == len(head)*WIDTH)
                for j, method in enumerate(METHODS):
                    path = f'{src}/{plan}/{method}/'
                    groups = defaultdict(lambda: defaultdict(Counter))
                    for i, q in enumerate(head):
                        k = i*WIDTH+j
                        row = stats(left[k],right[k],1<<q)
                        require(row['missing'] == int(not old.visible(plan,i,shift)))
                        windows = ('first','first8','all') if not i else (
                            'first8' if i < 8 else 'rest','all')
                        for window in windows:
                            groups[window][q].update(row)
                            for part in sections(kind,side,q):
                                data[path+window+'/'+part].update(row)
                    for window, by_q in groups.items():
                        record(blocks,path+window+'/'+lane,by_q)
    return dict(totals=data, blocks=blocks, design=design)


def audit(doc):
    seal = doc['seal']
    require(seal == load(SEAL) and seal['blocks'] == sum(ARCHIVES.values()) and
            seal['methods'] == list(METHODS) and seal['plans'] == list(PLANS))
    data, blocks = doc['totals'], doc['blocks']
    for src, n in ARCHIVES.items():
        d = Counter(doc['design'][src])
        require(d['n'] == d['paired'] + d['single'] == n)
        require(d['lines'] == 2*d['paired'] + d['single'])
        require(d['targets'] <= LIMIT*d['lines'] and d['prefix'] <= LIMIT*2*d['paired'])
        for plan, method in product(PLANS, METHODS):
            def value(window, part):
                return Counter(data.get(f'{src}/{plan}/{method}/{window}/{part}',{}))
            require(value('first','paired')['n'] == 2*d['paired'])
            require(value('first','single')['n'] == d['single'])
            require(value('all','paired')['n'] == d['prefix'])
            require(value('all','paired')['n']+value('all','single')['n'] == d['targets'])
            for window in WINDOWS:
                require(value(window,'paired') == value(window,'routine')+value(window,'agent'))
                require(value(window,'agent') == value(window,'preparation')+value(window,'incident'))
                require(value(window,'paired') == sum((value(window,f'q{i}') for i in range(6)),Counter()))
            for part in ('paired','single','agent','routine','incident','preparation',
                         *(f'q{i}' for i in range(6))):
                require(value('all',part) == value('first8',part)+value('rest',part))
                require(value('first',part) <= value('first8',part))
            for lane in ('routine','agent','single'):
                key = f'{src}/{plan}/{method}/all/{lane}'
                require(blocks.get(key,{}).get('n',0) == d['single' if lane=='single' else 'paired'])
    for key, r in data.items():
        src, rest = key.split('/',1)
        plan = 'full' if rest.startswith('full/') else '4/32'
        method, window, part = rest[len(plan)+1:].split('/')
        require(method in METHODS and window in WINDOWS and src in ARCHIVES)
        require(all(type(x) is int and 0 <= x <= r['n'] for x in r.values()))
        require(r['joined_h'] == r['reset_h']+r['gain']-r['loss'])
        require(r['joined_e'] == r['reset_e']+r['harm']-r['fixed'])
        require(max(r['gain']+r['loss'],r['fixed']+r['harm']) <= r['changed'] <= r['n']-r['missing'])
        for mode in ('reset','joined'):
            require(r[mode+'_h']+r[mode+'_e']+r[mode+'_set']+r['missing'] == r['n'])
        base = data[f'{src}/{plan}/base/{window}/{part}']
        require(r['n'] == base['n'] and r['missing'] == base['missing'])
        if part == 'single':
            require(r['changed'] == 0)
        if plan == 'full':
            require(r['missing'] == 0)
    for key, r in blocks.items():
        require(all(type(x) is int and 0 <= x <= r['n'] for x in r.values()))
        require(r['joined'] == r['reset']+r['gained_pass']-r['lost_pass'])
        for event in ('changed','harm','fixed','gain','loss'):
            require(r[event] <= data[key][event])
        if '/first/' in key:
            require(r['reset'] == data[key]['reset_h'] and r['joined'] == data[key]['joined_h'])


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--verify'],['--smoke']))
    action = sys.argv[1]
    if action == '--audit':
        audit(load(FILE))
        return
    smoke, create = action == '--smoke', action == '--collect'
    if create:
        require(not (HERE/FILE).exists() and not (HERE/SEAL).exists())
    docs, pins, prior, training = capture(smoke)
    if smoke:
        score(docs,prior)
        print('Technical check',len(pins))
        return
    meta = dict(methods=list(METHODS), plans=list(PLANS), limit=LIMIT,
                training=training, forecasts=seal_digest(prior))
    seal = commit(pins,meta,SEAL) if create else load(SEAL)
    require(seal['observations'] == seal_digest(pins) and all(seal[k] == v for k,v in meta.items()))
    doc = dict(seal=seal, **score(docs,prior))
    audit(doc)
    if create:
        with (HERE/FILE).open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(FILE) == doc)
    print('489C forecasts, windows, matched losses and single-task controls verified')


if __name__ == '__main__':
    main()
