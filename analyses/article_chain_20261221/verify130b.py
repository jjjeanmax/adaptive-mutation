"""Audit local consumption separately from the original IPC timing rules."""
from collections import Counter
import json
from pathlib import Path
import sys
import verify130 as v


def audit(folder):
    totals = Counter()

    def inspect(row,ref,slot):
        v.check(type(row) is dict and set(row)==v.SEEN|{'used','refined'},'local schema')
        raw = dict(row)
        mask, answer = raw.pop('used'), raw.pop('refined')
        t = raw['t']
        v.check(v.integers(t) and len(t)==7 and t[3]==t[4]
                and type(raw['exec_at']) is int and t[0]<=raw['exec_at']<=t[1], 'local clock')
        q = v.inspect(raw,ref,slot,local=True)
        v.check(type(mask) is int and mask==(1,2,1,0,2)[ref['handler']-1], 'used fields')
        allowed = v.views(dict(raw,mask=mask))[0]
        v.check(v.integers(answer) and answer==allowed, 'refined answer')
        due = min(v.LIMIT,ref['end']-t[2])
        elapsed = t[6]-t[2]
        totals['refined'] += answer==[q] and elapsed<due
        totals['paired_refined'] += answer==[q] and elapsed<min(due,ref['control_end']-ref['control_start'])
        return q

    return v.audit(folder,inspect_record=inspect)|dict(totals)


if __name__ == '__main__':
    print(json.dumps(audit(Path(sys.argv[1])),sort_keys=True))
