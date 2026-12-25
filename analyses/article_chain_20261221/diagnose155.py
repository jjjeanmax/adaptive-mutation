"""Cross-check which task family supplied the long singleton prefixes."""
from collections import Counter, defaultdict
import sys

import capture155 as a
import score155c as s


def audit():
    a.check(a.digest(a.HERE/'sealed155c.json')==s.PIN)
    raw = a.read('sealed155c')
    out = defaultdict(Counter)
    for name in a.SERIES:
        test = iter(a.unpack(raw['series'][name]['answers']))
        for r in a.records(name):
            block = r['spec']['block']
            if block<2 or (block<20 and name!=a.FIRST):
                continue
            train = block<20
            tape = None if train else next(test)
            group,stop = a.streams(r)
            case = r['spec']['case_id']
            for slot,(key,seq) in enumerate(group.items()):
                cuts = range(a.STEP,stop+1,a.STEP) if train else a.windows(group,stop)
                for i,cut in enumerate(cuts):
                    if not (seq[0].received_ns<cut and
                            (len(seq)==1 or seq[1].received_ns>=cut)):
                        continue
                    q = a.reference(r,key,cut)
                    age = (cut-seq[0].received_ns)//100_000_000
                    result = out[f'{"train" if train else "test"}/q{q}/{age}']
                    result[case]+=1
                    if not train and q==1 and i==len(cuts)-1:
                        masks = tuple(tape[i][slot][j][0][1] for j in (0,1))
                        out[f'last/{age}'][str(masks)]+=1
        a.check(next(test,None) is None)
    return dict(seal=s.PIN,by_case=out)


if __name__=='__main__':
    a.save('diagnose155',audit(),sys.argv[1:])
