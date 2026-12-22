"""Reproduce the observed decisions and counterfactuals without connecting to any guest."""
from collections import Counter
import sys

from collect import code
from guest import check, digest, encode, json, values
from observe import HERE, ROLES, DEADLINE, decide


PIN = 'e12265b22c0b4bd8ea46957a568b46891cbff18f72518d9a5c735c8bae7c82ab'
ALL = ['q'+str(i) for i in range(6)]
MODES = ('observed', 'reverse', 'withdraw', 'missing', 'silent')


def read(folder):
    raw = (folder/'index.json').read_bytes()
    check(digest(raw)==PIN)
    files = json.loads(raw)
    check(set(files)=={'code.json','controller.jsonl', *(r+'.jsonl' for r in ROLES)})
    for name,pin in files.items():
        check(digest((folder/name).read_bytes())==pin)
    check(json.loads((folder/'code.json').read_bytes())==code())
    def records(stem):
        return [json.loads(line) for line in (folder/(stem+'.jsonl')).read_bytes().splitlines()]
    return records('controller'), {r:records(r) for r in ROLES}


def reference(records):
    # Reconstruct the actual effect from the independently read SQL rows.
    # No estimate, inferred mechanism, order context or service reason is read.
    grant, work, database = (r['reply']['result'] for r in records)
    check(grant in ('lookup','retain'))
    lookup = [[values(i)[0],values(i)[0],None] for i in (1,2)]
    retain = [[values(i)[1],None,'saved'] for i in (1,2)]
    check(database in (lookup,retain))
    check(work == [[*values(i), *row] for i,row in enumerate(database,1)])
    return grant, 'lookup' if database==lookup else 'retain'


def summarize(rows, journals):
    check(len(rows)==120)
    check([len(journals[k]) for k in ROLES]==[120,240,120])
    counts = Counter()
    timings = []
    output = {k:Counter() for k in MODES}
    seen = set()
    prior = -1
    for i, row in enumerate(rows):
        events = row['records']
        tick = row['tick']
        start = events[0]['sent']
        check(prior < start < tick <= row['issued'] <= row['received'] <= row['finished'])
        prior = row['finished']
        op = events[0]['request']['op']
        for k,r in zip(ROLES,events,strict=True):
            check(journals[k][i*2 if k=='executor' else i]==r['reply'])
        check(journals['executor'][i*2+1]==dict(complete=op))
        ids = {op, *(r['request']['nonce'] for r in events)}
        check(len(ids)==4 and not ids & seen)
        seen.update(ids)
        grant, actual = reference(events)
        match = grant == actual
        counts[grant+'_'+actual] += 1
        timings.append(row['received']-start)
        check(row['answer']==decide(events,tick))
        check(row['answer']['common']['phases']==['q0'])
        # No receipt exists for the silently lost update. Do not feed the
        # hypothetical revocation to the observer in this counterfactual.
        for mode, totals in output.items():
            decision = (row['answer'] if mode in ('observed','silent') else decide(events,tick,mode))
            result = decision['checked']
            check(result['automatic_defender_action_authorized'] is False)
            phases = result['phases']
            check(phases in (ALL,['q0']))
            permitted = (match if mode=='observed' else (not match) if mode=='reverse'
                         else False if mode in ('withdraw','silent') else None)
            category = 'missing' if permitted is None else 'within' if permitted else 'outside'
            totals[category+('_ordinary' if phases==['q0'] else '_uncertain')] += 1
    check(sum(v for k,v in counts.items() if k.startswith('lookup_'))==60)
    check(sum(v for k,v in counts.items() if k.endswith('_lookup'))==60)
    return dict(cases=dict(counts),decisions={k:dict(v) for k,v in output.items()},
                common_ordinary=len(rows),calls=len(rows)*3,reads=len(rows)*2,
                within_deadline=sum(t<=DEADLINE for t in timings), maximum_ns=max(timings),
                minimum_ns=min(timings),criterion_ns=DEADLINE)


if __name__ == '__main__':
    result = summarize(*read(HERE/'records'))
    if '--verify' in sys.argv:
        check(result==json.loads((HERE/'result.json').read_bytes()))
    print(json.dumps(result,sort_keys=True,indent=2))
