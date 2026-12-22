"""Audit blinded inputs, hidden-dependency pairs and terminal counters offline."""
from collections import defaultdict
import json
import sys

from contrast.allocation import ARMS, schedule
import run_contrast as c
from verify import read, reconcile, check, summary, paired, joint

FOLDER = c.HERE/'contrast'
INDEX = '68ca3bde7d94a27d79f8da94e8f9051b2eee53c0f7c98ab2ae0e3a5c8cbe2d77'
PIN = '0a6e7b51c8830bcd04530ab9d9228649ef39784667212839370bd4523ef71e1b'


def load():
    return read(FOLDER/'observed', INDEX, PIN, c.PLAN, c.pins, schedule)


def same_inputs(ref, forecast):
    # Compare canonical policy inputs. Raw ids, times and switched services differ.
    job = ref['job']
    return (ref['seed'], ref['mandate'], ref['expected'], ref['reference'],
            {k:v for k,v in job.items() if k!='need'}, forecast['answer'])


def contrasts(data, rows):
    pairs = defaultdict(dict)
    outcomes = defaultdict(dict)
    for ref, forecast, row in zip(data['truth'][1:], data['forecasts'], rows, strict=True):
        arm, side, index = ref['policy'], ref['extra'], ref['block']
        key = (arm,side,index//2)
        need = ref['job']['need']
        check(need not in pairs[key] and need=='es'[index%2])
        y = row['y']
        good = joint(y if side or y is None else 1-y, row['s'])
        pairs[key][need] = (same_inputs(ref,forecast), row, good)
        outcomes[arm,side][index] = good
    check(len(pairs)==80)
    audits = []
    for (arm,side,k), twins in sorted(pairs.items()):
        check(set(twins)=={'e','s'})
        left, a, ga = twins['e']
        right, b, gb = twins['s']
        check(left==right)
        audits.append(dict(policy=arm,extra=side,group=k,candidate_equal=a['candidate']==b['candidate'],
                           admitted_equal=a['admitted']==b['admitted'],applied_equal=a['applied']==b['applied'],
                           actions=[a['applied'],b['applied']],joint=[ga,gb]))
    return dict(pairs=audits,
                versus_controls={arm:{name:paired(outcomes['PI_phase',side],outcomes[arm,side])
                                       for name,side in [('extra',True),('ordinary',False)]}
                                 for arm in ARMS if arm!='PI_phase'})


def report():
    data = load()
    rows = list(reconcile(data, c.select))
    return dict(summary(rows, ARMS), **contrasts(data, rows))


if __name__=='__main__':
    result = report()
    path = FOLDER/'result.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
    else:
        check(json.loads(path.read_bytes())==result)
    print('Verified 160 task episodes, 80 matched pairs, 1940 exchanges and 640 recorder rows.')
