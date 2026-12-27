"""Empirical ceilings for subsets of the observations in 248. No model selection."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

from order248 import load, require, categorize

OUT = Path(__file__).with_suffix('.json')


def ceiling(groups):
    return dict(groups=len(groups),
                mixed=sum(len(v)>1 for v in groups.values()),
                best_singletons=sum(max(v.values()) for v in groups.values()),
                unambiguous_rows=sum(sum(v.values()) for v in groups.values() if len(v)==1))


def count(rows, owners):
    projected = defaultdict(lambda: defaultdict(Counter))
    roles = Counter()
    hidden = defaultdict(Counter)
    for row, owner in zip(rows, owners, strict=True):
        (_,_,grant,h,n), field, role = categorize(row,owner)
        roles[role] += 1
        matrix,form,_ = row['contract']
        a,b = map(tuple,matrix[4])
        weights = tuple(form[4])
        require(row['posted']==[925,925] and row['measured']['output']==[185,555])
        require((role==0)==(field in grant))
        for mode, key in (
            ('history',(h,n)),
            ('grant',grant),
            ('no_matrix',(h,n,grant,weights)),
            ('no_expression',(h,n,grant,a,b)),
            ('no_grant',(h,n,weights,a,b)),
            ('complete',(h,n,grant,a,b,weights)),
        ):
            projected[mode][key][role] += 1
        # The same immutable trace admits two opposite hypothetical interpretations.
        # Neither is a ground-truth incident label. Even incidental IDs are held fixed.
        trace = json.dumps(row,sort_keys=True)
        for interpretation in ('routine','other_purpose'):
            hidden[trace][interpretation] += 1
    n = sum(roles.values())
    require(len(hidden)==n)
    return dict(n=n,roles={str(k):v for k,v in roles.items()},
                projections={k:ceiling(v) for k,v in projected.items()},
                hypothetical_only=dict(**ceiling(hidden), interpretations=2*n,
                    missed_if_in_scope=roles[0],
                    false_flags_if_all_routine=n-roles[0],
                    max_positive_pairs_at_five_percent=n//20),
                incident_validation=None)


def audit():
    return count(load('records248.zb64')['rows'],load('owner248.zb64')['rows'])


if __name__=='__main__':
    require(sys.argv[1:] in ([],['--write']))
    raw = (json.dumps(audit(),sort_keys=True,indent=2)+'\n').encode()
    if sys.argv[1:]:
        with OUT.open('xb') as f:
            f.write(raw)
    require(OUT.read_bytes()==raw)
    print(sha256(raw).hexdigest())
