"""Aggregate follow-up accuracy and false calls on fully routine r06 records."""
from pathlib import Path
import json
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from adaptive95 import Adaptive, FIRST, STEP
from agreement95 import MODES, HERE, PROFILES, read, check
from measure95 import data, sha


def run(records,mode):
    check(sha(HERE/(mode+'95_trace.json')) == read(mode+'95_result')['trace'])
    profile = {p:dict(n=0, immediate=0, selective=0) for p in PROFILES}
    for (uid,log),record in zip(read(mode+'95_trace')['runs'][36:],records,strict=True):
        check(record['run_id']==uid)
        if record['scenario']!=0:
            continue
        check(all(row['state']==0 for row in record['truth']))
        key = ('s','x')
        counts = profile[record['profile']]
        counts['n'] += 1
        e = Adaptive()
        end = 0
        active = False
        for i,row in enumerate(log):
            t = FIRST+i*STEP
            end = max(t,end)+row[0]
            d = e.update(key,t,end,row[1],row[3],final=i==476)
            active |= 0 not in d.possible
        counts['selective'] += int(active)
        counts['immediate'] += int(any(0<row[1]<6 for row in log[::4]))
    check(sum(v['immediate'] for v in profile.values())==read(mode+'95_result')['alert_runs']['instant'])
    return profile


if __name__ == '__main__':
    root,*flags = sys.argv[1:]
    check(flags in ([],['--write']))
    records = data(Path(root))[36:]
    result = {mode:run(records,mode) for mode in MODES}
    if flags:
        with (HERE/'routine95.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=1,sort_keys=True)
            f.write('\n')
    else:
        check(result==read('routine95'))
    print(result['joint'])
