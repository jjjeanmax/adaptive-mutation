"""What would changing the role input change? Offline, fixed control logic, no new outcomes."""
from collections import Counter, defaultdict
from contextlib import closing
import json
import sqlite3

from contrast26 import audit as a
from reservation import monitor


def summarize(groups):
    return dict(cells=len(groups),
                mixed=sum(len(v)>1 for v in groups.values()),
                rows=sum(sum(v.values()) for v in groups.values()),
                maximum=sum(max(v.values()) for v in groups.values()))


def actual_role(ordinary, mechanism, facts, seed):
    """Use one retrospective bit plus the previously observed mechanism."""
    a.check(type(ordinary) is bool and mechanism in a.PHASES[1:])
    return monitor.choice.pick('PI_phase', ['q0' if ordinary else mechanism], facts, seed)


def audit():
    data = a.load(a.PIN, a.INDEX)
    with closing(sqlite3.connect((a.OBS/'recipient.sqlite').as_uri()+'?mode=ro', uri=True)) as db:
        rows = a.reconcile(data, db)
    summary = dict(a.score(rows), pin=a.PIN, index=a.INDEX,
                   calls=len(data['calls']), sqlite_rows=4*len(rows))
    a.check(summary == json.loads((a.run.BASE/'result.json').read_bytes()))
    arms = defaultdict(dict)
    for i, row in enumerate(rows):
        arms[row['block'],row['case'],row['extra']][row['arm']] = (i,row)

    totals = Counter()
    phase_stats = defaultdict(Counter)
    cells = defaultdict(Counter)
    grouped = defaultdict(Counter)
    split = defaultdict(Counter)
    detailed = defaultdict(Counter)
    signatures = set()
    for (_,_,extra), policies in arms.items():
        i, row = policies['phase']
        baseline = policies['observable'][1]
        static = policies['static'][1]
        frame = data['issued'][2*i]
        tick = frame['tick']
        arm,seed,recs = a.run.view(*data['calls'][i*14:i*14+3])
        who = recs[0]['reply']['identity']
        a.check(arm=='phase' and row['valid'])
        # The mechanism is re-read from measurements before the archived tick.
        state,keep,facts,service = monitor.check_inputs(who,recs,tick)
        grant,work,receipt = [item['reply']['answer'] for item in recs]
        x,y,z = grant['grant'],work['target'],receipt['box']
        relations = (x is not None,x==y,y==z,x==z)
        code, = monitor.classify(who['operation'],service)
        a.check(row['facts']==facts and row['mechanism']==code)
        direct = a.run.operation_control.direct(recs,tick)
        a.check(direct == baseline['selected'])
        a.check(static['selected']==static['applied']=='a0')
        a.check(row['selected']==row['applied'] and baseline['selected']==baseline['applied'])
        # Reference-only alternatives. No label enters the feature keys.
        reference = data['truth'][i+1]
        a.check(who==reference['identity'] and row['truth']==reference['reference'])
        ordinary = not extra
        q = row['truth']
        a.check(ordinary == (q=='q0'))
        oracle = monitor.choice.pick('PI_phase',[q],facts,seed)
        role = actual_role(ordinary,code,facts,seed)
        signatures.add((facts,q))
        changed = oracle!=row['selected']
        counts = dict(observed=1, correct=int(row['phases']==[q] and row['ack']<a.LIMIT),
                      excluded=int(q not in row['phases']),
                      ambiguous=int(len(row['phases'])>1),
                      binary_agrees=int(oracle==role),
                      direct_agrees=int(direct==row['selected']),
                      changed=int(changed), same_outcome=int(row['y']==baseline['y']))
        totals.update(counts)
        phase_stats[q].update(counts)
        if changed:
            if oracle=='a0':
                a.check(ordinary and static['strict']==1)
                totals['change_to_hold'] += 1
                totals['lost_routine_in_phase_arm'] += int(row['strict']==0)
            else:
                a.check(extra and row['applied']==baseline['applied']==static['applied']=='a0')
                totals['unexecuted_proposal'] += 1
        cells[code,facts,keep,state][q] += 1
        grouped[code,facts,keep,state][oracle] += 1
        split[code,facts,keep,relations][q] += 1
        detailed[code,facts,keep,relations][oracle] += 1

    a.check(len(arms)==320 and len(signatures)==12)
    return dict(totals=dict(totals), phases={k:dict(v) for k,v in sorted(phase_stats.items())},
                matched=summary['paired']['phase/observable'], phase_limit=summarize(cells),
                choice_limit=summarize(grouped), detailed_phase_limit=summarize(split),
                detailed_choice_limit=summarize(detailed), new_executions=0)


if __name__ == '__main__':
    print(json.dumps(audit(),sort_keys=True, indent=2))
