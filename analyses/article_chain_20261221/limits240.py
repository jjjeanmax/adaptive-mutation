"""Necessary counts, independent of confidence calibration. No use of follow-up labels as features."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PIN = 'a78d8714d5ce4885dbf9c12133ccd0afeef74003d0fa4614012f47068356fd6e'


def counts(p):
    # A timely correct linked singleton must also be a correct linked singleton.
    # Treat even an incorrect claimed link as potentially usable for the ceiling.
    n = p.get('n',0)
    claims = p.get('assigned',0)
    linked = p.get('linked',0)
    excluded = p.get('excluded',0)
    if not (0 <= linked <= claims <= n and 0 <= excluded <= n-linked):
        raise ValueError('inconsistent counts')
    if not n:
        return None
    target = (4*n+4)//5
    return dict(n=n,claims=claims,linked=linked,excluded=excluded,required=target,
                more_claims_required=max(0,target-claims),
                more_linked_required=max(0,target-linked),
                maximum_late_if_no_other_loss=max(0,linked-target) if linked>=target else None,
                exclusions_over_limit=max(0,excluded-n//20))


def audit(data):
    if sha256(data).hexdigest()!=PIN:
        raise ValueError('expected frozen comparison')
    src = json.loads(data)
    result = {}
    for key,summary in src['summary'].items():
        pooled = [counts(p) for p in summary['phases']]
        runs = [[counts(p) for p in r['phases']] for r in src['runs'][key]]
        for j,c in enumerate(pooled):
            for name in ('n','claims','linked','excluded'):
                if c[name]!=sum(row[j][name] for row in runs if row[j]):
                    raise ValueError('pooling')
        full = [i for i,row in enumerate(runs) if all(row)]
        if full!=summary['full']:
            raise ValueError('incomplete run')
        ceilings = [i for i in full if all(not p['more_claims_required'] for p in runs[i])]
        passed = [i for i in full if all(not p['more_linked_required'] and
                                          not p['exclusions_over_limit'] for p in runs[i])]
        if passed!=summary['linked_runs']:
            raise ValueError('wrong threshold')
        result[key] = dict(pooled=pooled,runs=runs,full=full,
                           enough_claims_by_phase=ceilings,passed_before_time=passed)
    return dict(source=PIN,delivery=None,corporate=None,arms=result)


if __name__=='__main__':
    out = HERE/'limits240.json'
    body = (json.dumps(audit((HERE/'compare240c.json').read_bytes()),sort_keys=True,
                       separators=(',',':'))+'\n').encode()
    if sys.argv[1:]==['--write'] and not out.exists():
        with out.open('xb') as f:
            f.write(body)
    if out.read_bytes()!=body:
        raise ValueError('changed results')
    print(sha256(body).hexdigest())
