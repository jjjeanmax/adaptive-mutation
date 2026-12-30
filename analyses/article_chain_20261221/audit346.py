"""Exhaustive paired assignments at the 11 known discontinuities; aggregates only.

Run with the project Python, -I -B audit346.py [forecast346 SHA256].
Mask order D/R/U/M/S. Branch keys give the last two operations oldest
first, + for HTTP 200, then / and the inference mask for this history.
The branch count is not a probability.
"""
from bisect import bisect_left, bisect_right
from collections import Counter
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import source346 as source
import audit344 as fit

check = source.check
UNKNOWN = (0,) * 5


def kind(e):
    p = e['path']
    if e['method'] == 'POST':
        return {'/session':'O', '/handoff':'H', '/relay':'J'}[p]
    check(e['method'] == 'GET')
    if e['target'] == 'registry':
        return 'G'
    if p == '/items' or p.startswith('/items/'):
        return 'C'
    if p in ('/', '/info'):
        return 'D'
    if p.startswith('/relay/'):
        return 'R'
    return 'X'


def branch(http, clients, index):
    # Keep both complete histories in each assignment, including indices of
    # every call. No suffix equivalence or recombination of different paths.
    end = http[index]['received_s']
    arrivals = [(e['received_s'], j, None) for j,e in enumerate(http[:index])]
    arrivals += [(c['time_s'], None, c) for c in clients if c['time_s'] < end]
    arrivals.sort(key=lambda e:e[0])
    check(all(x[0]<y[0] for x,y in zip(arrivals,arrivals[1:])))
    paths = [((), (), None, None)]
    for at, j, returned in arrivals:
        check(at < end)
        nxt = []
        if j is not None:
            for a,b,x,y in paths:
                if x is None:
                    nxt.append((a+(j,), b, j, y))
                if y is None:
                    nxt.append((a, b+(j,), x, j))
        else:
            side = source.own.ACTORS.index(returned['actor'])
            for assignment in paths:
                pending = assignment[2+side]
                if pending is None or http[pending]['status'] != returned['status']:
                    continue
                a,b,x,y = assignment
                nxt.append((a,b,x,None) if side else (a,b,None,y))
        check(len(nxt) > 0)
        paths = nxt
    return paths


def project(http, paths, side, infer):
    suffixes = {p[side][-32:] for p in paths if p[side+2] is None}
    if not suffixes:
        return UNKNOWN, {}, 0
    counts = Counter()
    def value(j):
        return (kind(http[j]), http[j]['status']==200) if j>=0 else fit.START
    aligned = [((s[::-1])+(-1,))[:32] for s in suffixes]
    union = 0
    restart = False
    for suffix in aligned:
        seq = tuple(map(value,suffix))
        mask, _ = infer('C', seq)
        restart |= seq[:2] == (('G',True), ('O',True))
        union |= mask
        pattern = ''.join(v[0]+('+' if v[1] else '-') for v in reversed(seq[:2]))
        counts[pattern+'/'+str(mask)] += 1
    # Each completed position on this lane has the same observed client
    # return in every assignment. Only service-event identities can differ.
    fixed, merged, cut = [], [], []
    ambiguous = False
    for col in zip(*aligned, strict=True):
        opts = set(map(value,col))
        symbols = ''.join(sorted({op for op,ok in opts}))
        success, = {ok for op,ok in opts}
        merged.append((symbols, success))
        if len(set(col)) == 1:
            fixed.append(value(col[0]))
            if not ambiguous:
                cut.append(value(col[0]))
        else:
            ambiguous = True
    def pred(history):
        return infer('C',tuple(history))[0]
    return (pred(fixed), pred(cut), union, pred(merged), union | (2 if restart else 0)), counts, len(aligned)


def selected(base, folder, src):
    # Select sites from the previous audit only. No other held-out information
    # is passed to the history enumeration. The current status is never used.
    old = source.compact(folder/(src+'.z'), source.PINS[src][0])
    raw = {r['run_id']:r for r in source.own.runs(base,src)
           if r['split'] not in ('validation','train')}
    order = {k:i for i,k in enumerate(raw)}
    for record in old:
        if record['split'] in ('validation','train'):
            continue
        r = raw[record['id']]
        for side, who in enumerate(source.own.ACTORS):
            line = [e for e in record['rows'] if e[5]==who]
            ends = [e['time_s'] for e in r['clients'] if e['actor']==who]
            for v,w in zip(line,line[1:]):
                if v[3:5] != ['/session',200] or w[1]!='GET':
                    continue
                if w[3]!='/items' and not w[3].startswith('/items/'):
                    continue
                if bisect_left(ends,w[7])-bisect_right(ends,v[7]) < 2:
                    continue
                http = sorted(source.own.direct(r).values(),key=lambda e:e['received_s'])
                j, = [j for j,e in enumerate(http) if e['received_s']==w[7]]
                check(kind(http[j]) == 'C')
                yield order[record['id']], r, http, j, side, w[6]


def audit(base, folder, seal=None):
    training = list(fit.training.training())
    check(len(training)==672 and sum(map(len,training))==167974)
    infer = fit.direct([(int(j>=144),s) for j,s in enumerate(training)])
    check('phase_request_paths' not in sys.modules)
    out = {'q1':Counter(), 'q3':Counter()}
    results = []
    for src in ('r05','r06'):
        for rid,record,http,j,side,q in selected(base,folder,src):
            paths = branch(http, record['clients'], j)
            sides = [project(http,paths,k,infer) for k in (0,1)]
            masks, counts, n = sides[side]
            check(n and q in (1,3))
            mixed = tuple(x|y for x,y in zip(sides[0][0], sides[1][0]))
            expected = bytes(v for col,_,_ in sides for v in (col if col[0] else (63,)*5))
            expected += bytes(mixed) + max(s[2] for s in sides).to_bytes(2,'big')
            results.append((src,rid,j,expected))
            a = out['q'+str(q)]
            a.update(sites=1, joint_assignments=len(paths), different_suffixes=n)
            pattern = ','.join(sorted(counts))
            a['branches ' + pattern] += 1
            a['bound '+'/'.join(map(str,masks))] += 1
            a['unbound '+'/'.join(map(str,mixed))] += 1
            a['q1_from_U'] += int(bool(masks[2]&2))
            a['q1_added_S'] += int(masks[4]!=masks[2])
            for label,row in (('bound',masks),('unbound',mixed)):
                for arm,mask in zip('DRUMS',row,strict=True):
                    a[label+'_'+arm+'_exact'] += int(mask == 1<<q)
                    a[label+'_'+arm+'_excluded'] += int(not mask & 1<<q)
    check(out['q1']['sites']==4 and out['q3']['sites']==7)
    if seal:
        rows = source.compact(base/'forecast346.z',seal)['records']
        for src,rid,j,expected in results:
            last,reason,code = rows[src][rid][0]
            check(j < last and reason is None)
            check(bytes.fromhex(code)[25*j:25*j+17] == expected)
        out['checked'] = dict(positions=len(results),masks=15*len(results),counts=len(results))
    check('phase_request_paths' not in sys.modules)
    return out


if __name__ == '__main__':
    print(json.dumps(audit(source.ROOT,source.COPY,*sys.argv[1:]),indent=2))
