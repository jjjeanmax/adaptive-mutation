"""Paired, retrospective policy selection. No simulated file, no intervention on a live system."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import sys

import verify_field_grants as audit


def choices(prediction):
    """No truth, third fragment or actual disk outcome can affect policy selection."""
    scoped = prediction['estimate']['scoped']
    timely = prediction['received_ns']-prediction['start_ns'] <= 250_000_000
    if not timely or not scoped['valid']:
        return dict(open=False, always=True, positive=False, possible=True, mismatch=False)
    return dict(open=False, always=True, positive=scoped['immediate'] in (['q3'],['q5']),
                possible=bool({'q3','q5'}.intersection(scoped['cautious'])),
                mismatch=scoped['positions']==['q3','q5'])


def report():
    original = audit.report()  # Check every pin, deadline order and byte projection first.
    results = {}
    for mode in audit.MODES:
        def rows(name):
            path = audit.ROOT / mode / (name+'.jsonl')
            return map(json.loads,path.read_bytes().splitlines())

        plans = {r['operation']:choices(r) for r in rows('predictions')}
        labels = {(r['session'],r['tasks'][i%2],i//2+1):role
                  for r in rows('truth') for i,role in enumerate(r['bits'])}
        files = {arm:{r['operation']:r['content'] for r in rows(arm+'_final')} for arm in audit.ARMS}
        totals = defaultdict(Counter)
        strata = defaultdict(lambda:defaultdict(Counter))
        for selection in rows('choices'):
            op = selection['operation']
            role = labels[audit.key(selection)]
            allowed = {audit.field(p,r,c) for p,r,c in product(audit.PARTS,selection['allowed'],audit.COLUMNS)}
            _, routine, target, required = audit.project(mode,role,selection)
            control = bool(role)
            changed = files['filter'][op]!=files['open'][op]
            for name, apply in {**plans.pop(op),'oracle':control}.items():
                result = audit.outcomes(files['filter' if apply else 'open'][op],allowed,routine,target,required)
                result.update(checks=int(apply), checks_on_routine=int(apply and not control),
                              prevented_fields_event=int(apply and changed),
                              omitted_effective_check=int(not apply and changed),
                              differs_from_oracle=int(apply!=control),
                              disk_differs_from_oracle=int(apply!=control and changed))
                totals[name].update(result)
                strata[name]['q'+str(role)].update(result)
        audit.require(not plans,'unscored operation')
        for label,arm in [('open','open'),('always','filter')]:
            expected = original['modes'][mode]['outcomes'][arm]['all']
            audit.require(all(totals[label][k]==v for k,v in expected.items()),'inconsistent byte-level control')
        results[mode] = dict(total=totals,by_role=strata)
    return dict(index_sha256=audit.INDEX, modes=results,
                scope='Retrospective selection of one recorded file per operation. The last-fragment '
                      'filter is unchanged across policies. Oracle uses hidden role only. Every operation '
                      'has both files, with no cross-operation feedback or measured deployment cost.')


if __name__ == '__main__':
    data = report()
    if sys.argv[1:]==['--verify']:
        audit.require(json.loads(Path(__file__).with_name('field_grants_policy.json').read_bytes())==data,
                      'field policy selection changed')
        print('matched six policy selections on both disk results of 972 operations')
    else:
        print(json.dumps(data,sort_keys=True,indent=2))
