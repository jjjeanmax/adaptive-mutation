"""Early observability bound on the balanced *design*, not on all telemetry.

Normalize away opaque IDs and timestamps. Do NOT include the alteration flag,
which would leak the future. Size may even be known. For an incident-linked
read the role is already resolved. Each class of byte patterns and loads
contains two different eventual uses. This argument concerns forecasts of
the later use, not the actual phase of the first service request.
"""
from collections import defaultdict, Counter
from itertools import product
from pathlib import Path
import json


def bound():
    rows = json.loads((Path(__file__).parent/'matched357.json').read_text('utf8'))
    groups = defaultdict(Counter)
    for condition,final,size in product(('distinct','same','changed'),(0,1),(1,128)):
        key='value'
        body='value' if condition=='same' else 'content'
        selected = (key,body)[1-final if condition=='changed' else final]
        groups[(key,body,selected,size)]['q5' if final else 'q3']+=24
    assert len(groups)==6 and all(g=={'q3':24,'q5':24} for g in groups.values())
    for path in ('local','ipc'):
        for condition in ('distinct','same','changed'):
            for q in ('q3','q5'):
                v=rows['phase'][f'{condition}/field/{path}/{q}']
                assert v['n']==48
                assert v['correct']==48*(condition=='distinct')
                assert v['exclusion']==48*(condition=='changed')
                assert v['unresolved']==48*(condition=='same')
    n=sum(v['q3'] for v in groups.values())
    assert n==sum(v['q5'] for v in groups.values())==144
    budget=n//20
    # In each group predicting q3 excludes exactly as many q5, and conversely.
    # Whole classes cost 24 exclusions each, more than the per-phase budget.
    forced=sum(max(v.values()) for v in groups.values())
    assert min(min(v.values()) for v in groups.values())>budget
    required=(4*n+4)//5
    print(dict(classes=len(groups),n_each=n,forced_upper=forced,
               allowed_exclusions_each=budget,needed_correct_each=required,
               deterministic_singletons_under_budget=0,
               expected_correct_under_5pct_each=2*n*.05))


if __name__=='__main__':
    bound()
