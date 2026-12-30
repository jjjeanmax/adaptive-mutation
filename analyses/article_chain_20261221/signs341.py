"""Count two direct controls without importing the counter or the rule from draft 96."""
from collections import Counter
import hashlib
import hmac
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import checkdraft341 as d


def pair(k):
    plan,script=d.modules()
    opened,sealed=plan.build(d.H(f'collection96-signs|{k}'.encode()))
    rows=Counter()
    for r,s in zip(opened['rows'],sealed['rows'],strict=True):
        if r['part']!=4 or r['reserve'] or r['position'] not in (1,5):
            continue
        case=r['cell']['case']
        entries=script.timeline(r,s)['executors']
        for loss in ((0,0.02,0.1,0.25) if case=='mixed' else (0,)):
            expected={}
            for e in entries:
                slot=e['slot']
                secret=bytes.fromhex(s['seeds']['loss'])
                seq=''
                for i,q in enumerate(e['requests'][:-1],1):
                    if loss:
                        msg=f'requests|{loss}|{slot}|{i}'.encode()
                        raw=hmac.digest(secret,msg,hashlib.sha256)
                        if int.from_bytes(raw[:8],'big')/2**64<loss:
                            continue
                    seq+=q['op'] if q['expect']==200 or q['op']=='O' else '-'
                expected[s['purpose'][slot]]=('OOO' in seq[-48:],seq.endswith('C'*17))
            group=f'{case}/{loss}'
            rows[group+'/pairs']+=1
            for key,a,b in zip(('opens','catalog'),expected['training'],expected['routine']):
                rows[group+'/'+key]+=a and not b
    return rows


if __name__=='__main__':
    from concurrent.futures import ProcessPoolExecutor
    d.check(sys.argv[1:] in ([],['--write']))
    totals=Counter()
    with ProcessPoolExecutor(max_workers=6) as pool:
        for record in pool.map(pair,range(100)):
            totals.update(record)
    print(d.old.cap.t.verify_or_write(d.HERE/'signs341.json',totals,bool(sys.argv[1:])))
