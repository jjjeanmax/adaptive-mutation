"""Retrospective origin accounting with no assignments reconstructed from labels."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import score128b as s
from collect128 import sets, require
from phase_common_origin import Claim, Insert, Invocation, possible


def analyze(rows):
    out = {}
    for branch,name in enumerate(('registered','common_error')):
        methods = defaultdict(Counter)
        widths = defaultdict(Counter)
        for row,truth in rows:
            key = Invocation(*row['key'])
            start,stamp,received,_,_ = row['t']
            event = Insert(key,row['receiver'],tuple(row['columns']),row['kind'],start,stamp)
            nominee = row['reservations'][branch]
            # Both lists encode the booking. Collapse this provenance group
            # to its single timestamped witness, without inventing list times.
            if branch == 0:
                require(list(map(list,sets(nominee))) == row['docs'], 'recorded lists')
            require(set.intersection(*map(set,sets(nominee))) == {nominee}, 'shared order')
            records = [Claim(key,'order',(nominee,),row['booked'],row['arrived'])]
            for k,limit in [('trusted',0),('one_bad',1)]:
                answer = possible(event,received,key,tuple(records),exercise=True,
                                  changed=row['changed'],complete_values=True,max_bad=limit)
                if limit==0:
                    require(tuple(row['views'][7+branch]) == answer,'decision drift')
                q = truth['q']
                methods[k].update(n=1,excluded=q not in answer,correct=answer==(q,),
                                  ambiguous=len(answer)>1,omits_normal=0 not in answer,
                                  singleton=len(answer)==1)
                widths[k][str(len(answer))] += 1
        out[name] = dict(methods=methods,sizes=widths)
    return out


if __name__=='__main__':
    source,data = s.load()
    result = dict(inputs=source['sha256_lf'],results=analyze(data))
    dest = Path(__file__).with_name('root128_result.json')
    if sys.argv[1:]==['--write']:
        with dest.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,sort_keys=True,indent=1)
            f.write('\n')
    else:
        require(not sys.argv[1:] and result==json.loads(dest.read_bytes()),'reproduction')
    print(result['results'])
