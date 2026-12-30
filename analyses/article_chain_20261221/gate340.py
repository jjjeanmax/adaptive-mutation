"""Post-hoc count of calls blocked by a missing *prior* receipt on the line.
The new alias and the reference role are used off-line only, never as input.
"""
from pathlib import Path
from collections import Counter,defaultdict
import json
import sys
import zlib
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture340n as c
from capture340n import cap,digest,check,HERE,b64decode

DEST=HERE/'gate340.json'


def audit(root):
    cap.audit.provenance(root)
    pin=json.loads((HERE/'seal340n.json').read_bytes())['sha256']
    check(digest(c.DEST)==pin)
    cases=json.loads(zlib.decompress(c.DEST.read_bytes()))['results']
    out=defaultdict(Counter)
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        if i not in cap.FULL:
            continue
        actor={x['actual_response_binding']['request_id']:x['actor'] for x in rec['clients']}
        routes=[(e['request_id'],e['target'],c.d.v.h.subtype(e['path']))
                for e in rec['events'] if cap.p.direct(e)]
        for lag in c.LAGS:
            rows=c.inputs(rec,i,cap.MODES[0],routes,lag)
            established,confirmed={},set()
            blocked,routine=[],[]
            for event,kind,grants,ordinary,site in rows:
                at,q,receipts=event[:3]
                confirmed.update(x.token for x in receipts)
                old=established.get(q.before)
                # Same-tick entries have another rule for an immediate successor.
                blocked.append(old is not None and old[1]<at and old[0] not in confirmed)
                routine.append(actor[q.token]=='legit')
                after=grants[0].after if grants is not None else ordinary[0].after
                if after!=q.before:
                    established.pop(q.before,None)
                established.setdefault(after,(q.token,at))
            for m in range(49):
                for side in range(2):
                    for step in (1,3):
                        key=f'{i}/{m}/{side}/{step}/{lag}'
                        bits=b64decode(cases.pop(key)['data'],validate=True)
                        for sel,col in (('new',3),('intact',5)):
                            group=out[f'{step}/{lag}/{sel}']
                            for b,r,val in zip(blocked,routine,bits[col::6],strict=True):
                                group['n']+=1
                                group['all']+=int(val==63)
                                group['before_first_receipt']+=int(b)
                                group['all_before_first_receipt']+=int(val==63 and b)
                                group['routine']+=int(r)
                                group['routine_all']+=int(r and val==63)
                                group['routine_before_first_receipt']+=int(b and r)
                                group['routine_all_before_first_receipt']+=int(r and val==63 and b)
    check(not cases)
    return dict(sha256=pin,aggregate=out)


if __name__=="__main__":
    print(cap.t.verify_or_write(DEST,audit(Path(sys.argv[1])),sys.argv[2:]==['--write']))
