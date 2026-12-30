"""Apply alternatives to the same sealed 346 answers. No refitting."""
from pathlib import Path
from collections import Counter, defaultdict
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import score346 as s
from score346 import c, check, H
from phase_request_instance import reconcile

OUT = HERE/'adjust347.json'
ARMS = ('D','M','supported','reserve')


def row(raw):
    a, b = reconcile(raw[:5]), reconcile(raw[5:10])
    # Infeasible lanes were saved as 63, so they cannot trigger a widening.
    both = raw[13]
    v = [both | ((a[j] & ~a[0]) | (b[j] & ~b[0])) for j in range(3)]
    return raw[0],*a,0,raw[5],*b,0,raw[10],*v,0


def score():
    data = s.DEST.read_bytes()
    check(H(data) == json.loads((HERE/'seal346.json').read_bytes())['sha256'])
    doc = json.loads(zlib.decompress(data))
    check(doc['pins'] == c.pins())
    prior = json.loads(s.OUT.read_bytes())
    totals, gates, bounds, vs = (defaultdict(Counter) for _ in range(4))
    for name in ('r04','r05','r06'):
        for rec, store in zip(c.runs(name), doc['records'][name], strict=True):
            known, coupled, direct, order = s.reference(rec)
            complete = len({v for _, v in known.values()}) == 6
            for mode,(last,stop,hexdata) in zip(s.MODES, store, strict=True):
                key = name+'/'+mode
                buf = bytes.fromhex(hexdata)
                check(len(buf) == 25*len(order) and not stop)
                col = [row(buf[i:i+15]) for i in range(0,len(buf),25)]
                for kind in ('line','common'):
                    for arm, variant in enumerate(ARMS):
                        label = key+'/'+kind+'/'+variant
                        six = [Counter() for q in range(6)]
                        for j, (line,q) in known.items():
                            pos = 5*line if kind == 'line' else 10
                            line_data = col[j]
                            x, base = line_data[pos+arm], line_data[pos]
                            s.add(six[q], x, q, base)
                        for q, counter in enumerate(six):
                            totals[label+'/q'+str(q)].update(counter)
                            totals[label].update(counter)
                        stable, robust = s.bounds(coupled, col, kind, arm, six)
                        bounds[label].update(stable)
                        if complete:
                            valid = all(min(s.gaps(t)) >= 0 for t in six)
                            if arm == 0:
                                ref = valid, robust
                            gates[label].update(n=1, known=valid, robust=robust,
                                                regressed=ref[0] and not valid,
                                                regressed_robust=ref[1] and not robust)
                            if arm == 1:
                                compare = valid,robust
                            if arm > 1:
                                vs[label].update(lost=compare[0] and not valid,
                                                 lost_robust=compare[1] and not robust)
    for k in gates:
        if k.endswith(('/D','/M')):
            old = k[:-1] + ('delete' if k[-1]=='D' else 'columns')
            for saved, fresh in (('known',totals),('gates',gates),('bounds',bounds)):
                check(prior[saved][old] == fresh[k])
    return dict(known=totals, gates=gates, bounds=bounds, vs_M=vs, sha256=H(data))


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    raw = (json.dumps(score(), sort_keys=True, indent=2)+'\n').encode()
    if sys.argv[1:]:
        with OUT.open('xb') as f:
            f.write(raw)
    check(OUT.read_bytes() == raw)
    print(H(raw))
