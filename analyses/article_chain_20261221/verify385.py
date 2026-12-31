"""Independent check of aggregate attribution and loss results, with no phase model."""
import hashlib
import json
from pathlib import Path
from collections import Counter

HERE = Path(__file__).resolve().parent


def require(ok):
    if not ok:
        raise ValueError('inconsistent aggregate')


def check(source, result):
    raw = json.loads((HERE/f'records{source}.json').read_bytes())['rows']
    pins = json.loads((HERE/'seal385.json').read_bytes())[source]
    require(hashlib.sha256(json.dumps(pins, separators=(',',':')).encode()).hexdigest()==result['seal'])
    simple, exact = 0, 0
    windows = Counter()
    for r in raw:
        stop = r['stop']
        all_calls = [c for field in ('background','episodes') for j in r[field] for c in j['calls']]
        for c in (c for c in all_calls if c['send'] < stop):
            # A send with no other ready-but-unsent matching call is forced by
            # induction if all the earlier sends were likewise forced.
            t = c['send']
            matches = [z for z in all_calls if z['verb']==c['verb'] and z['ready'] < t <= z['receipt']]
            simple += len(matches)==1
            require([z for z in matches if z['send'] >= t] == [c])
            exact += 1
        bounds = [x for x in r['ref'] if x[0]<stop]
        stamps = sorted([j['start'] for field in ('background','episodes') for j in r[field]] +
                        [z[k] for z in all_calls for k in ('ready','receipt')])
        for i,(start,q) in enumerate(bounds):
            if not i or q:
                continue
            j, = [j for j in r['episodes'] if j['start'] <= start <= j['registered']]
            end = min(start+250000000, stop, bounds[i+1][0] if i+1<len(bounds) else stop)
            first = next((t for t in stamps if j['registered'] < t < stop), None)
            for ms in (0,1,30):
                why = ('no_message' if first is None else 'after_record'
                       if first+ms*1000000>=stop else 'deadline'
                       if first+ms*1000000>=end else 'hit')
                windows[ms,why] += 1
    total=result['untagged']['calls']['total']
    require((simple,exact)==(total['simple'],total['match']) and total['wrong']==0)
    require(total['match']==total['n'])
    require(result['clean']['calls']['total']['joint']==total['joint'])
    for ms in (0,1,30):
        require(windows[ms,'hit']==result['untagged']['end'][str(ms)]['timely'])
    print(source, 'send',simple,exact, 'retirement',dict(windows))
    offsets=list(result['offsets'].values())
    require(len(offsets)==32)
    for k,data in enumerate(('all','lost')):
        group=[x[data] for x in offsets]
        require(sum(c[0] for c in group)==exact*(32 if k==0 else 4))
        require(all(c[0]==c[3] and c[4]==0 for c in group))
        require(sum(c[2] for c in group)==(exact*28 if k==0 else 0)+4*simple)
    for i,ms in enumerate((0,1,30)):
        rows=[r['end'][i] for r in offsets]
        require(all(n==37 and received+last==n and direct==follow and early==0
                    and recovered<=missing and direct+recovered==timely
                    for n,received,early,direct,follow,timely,missing,recovered,last in rows))
        require(sum(r[6] for r in rows)==4*37)
        print(ms,'ms',min(r[5] for r in rows),max(r[5] for r in rows),
              sum(r[7] for r in rows),sum(5*r[7]>=4*r[6] for r in rows))


if __name__ == '__main__':
    data = json.loads((HERE/'results385.json').read_bytes())
    for name in ('316','316c'):
        check(name, data[name])
