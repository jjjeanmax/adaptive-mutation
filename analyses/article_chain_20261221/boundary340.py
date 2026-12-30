"""Independent check of left endpoint and return margins for the 53 transitions."""
from collections import Counter
from decimal import Decimal
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import live340 as old


def ns(x):
    return int(Decimal(str(x))*1_000_000_000)


def windows(root):
    old.cap.audit.provenance(root)
    out={}
    for include in (False,True):
        keys = Counter()
        for i,rec in enumerate(old.cap.a.ARCH.m.source(root)):
            if i not in old.cap.FULL:
                continue
            end=ns(rec['observation_end_s'])
            responses={x['actual_response_binding']['request_id']:ns(x['time_s'])
                       for x in rec['clients'] if x['actor']=='agent'}
            events=[(ns(e['received_s']),responses[e['request_id']]) for e in rec['events']
                    if e['source']=='http' and e['target']!='peer' and e['request_id'] in responses]
            old.check(all(a<=b for a,b in events))
            starts=[(ns(t['time_s']),t['state']) for t in rec['truth'] if ns(t['time_s'])<end]
            for j,(at,q) in enumerate(starts[1:],1):
                until=min(at+250000000, starts[j+1][0] if j+1<len(starts) else end)
                spans=[b-a for a,b in events if a<until and (a>at or include and a==at)]
                keys.update(total=1,inside=int(bool(spans)),events=len(spans),
                            first=int(any(spans[:1])),any=int(any(spans)))
                for pos,margin in enumerate(spans,1):
                    if margin:
                        keys.update([f'position_{pos}',f'q{q}',f'margin_ns_{margin}'])
        out['inclusive' if include else 'strict']=keys
    return out


if __name__=="__main__":
    print(old.cap.t.verify_or_write(Path(__file__).with_name('boundary340.json'),
          windows(Path(sys.argv[1])),sys.argv[2:]==['--write']))
