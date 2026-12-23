"""Independent recount of proposals. No admission, execution or outcome."""
from collections import Counter
import json
from pathlib import Path
import sys
import inputs55 as plan

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LOOP = HERE.parent/'closed_loop'


def verify():
    pins = json.loads((HERE/'rules.json').read_bytes())
    if (len(pins)!=56 or any(plan.sha((ROOT/p).read_bytes().replace(b'\r\n',b'\n'))!=v
                             for p,v in pins.items())):
        raise ValueError('rules differ from the frozen set')
    rows = plan.generate()
    if plan.manifest(rows)!=json.loads((HERE/'manifest.json').read_bytes()):
        raise ValueError('changed plan')
    sys.path.insert(0,str(LOOP))
    from ledger48.observer import view
    from approval49.observer import estimate
    from reservation.monitor import check_inputs
    from estimate import classify

    pairs = [('phase','observable'), ('ledger_phase','ledger_direct')]
    audit = {a: Counter() for a,b in pairs}
    across = Counter()
    seen = set()
    for row in rows:
        who, op, tick = row['who'],row['op'],row['tick']
        if who['operation']!=op or op in seen:
            raise ValueError('invalid binding')
        seen.add(op)
        _,seed,records,packet = view(*row['calls'])
        _,_,_,service = check_inputs(who,records,tick)
        if len(classify(op,service))!=1:
            raise ValueError('incomplete service')
        by_level = []
        for left,right in pairs:
            bins = audit[left]
            bins['n'] += 1
            proposals = []
            for policy in (left,right):
                _,seed,records,packet = view(*row['calls'])
                try:
                    ans = estimate(who,(policy,seed,records,packet),tick)
                except Exception as exc:
                    bins[policy + '_exception_' + type(exc).__name__] += 1
                    continue
                if ans['valid'] is not True:
                    bins[policy+'_invalid'] += 1
                    continue
                proposals.append(ans['selected'])
                if policy==left:
                    by_level.append(ans['selected'])
                bins[policy+'_'+ans['selected']] += 1
                if policy==left and len(ans['phases'])>1:
                    bins['ambiguous'] += 1
            if len(proposals)!=2:
                bins['incomplete'] += 1
            elif proposals[0]==proposals[1]:
                bins['same'] += 1
            else:
                bins['different'] += 1
        across['/'.join(by_level) if len(by_level)==2 else 'incomplete'] += 1
    return {**{arm:dict(v) for arm,v in audit.items()},'by_level':dict(across)}


if __name__ == '__main__':
    report = verify()
    print(report)
    target = HERE/'proposals.json'
    if sys.argv[1:]==['--write']:
        with target.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(report,f,indent=2,sort_keys=True)
            f.write('\n')
    elif sys.argv[1:] or report!=json.loads(target.read_bytes()):
        raise ValueError('proposal recount')
