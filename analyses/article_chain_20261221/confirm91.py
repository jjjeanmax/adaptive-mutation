"""Post-hoc sensitivity only. Compare the same two recorded votes at a shared deadline."""
import sys
from pathlib import Path
from collections import Counter

sys.path.insert(0,str(Path(__file__).resolve().parent))
import audit91
from cadence85 import (HERE, DENSE, PROFILES, changes, check, read, runs, sha, timeline,
                       windows, write)

RULES = {'unchanged':(), 'confirm0':(0,), 'confirm01':(0,1), 'confirm_all':tuple(range(6))}
EXTRAS = (0,1)


def combine(base,current,confirm):
    if any(type(q) is not int or q not in range(7) for q in (base,current)):
        raise ValueError('invalid phase')
    return 6 if current in confirm and current != base else current


def score(rows,rule,extra_ms):
    cells = {}
    detail = {}
    overall = []
    transitions = Counter()
    for p in PROFILES:
        group = []
        for raw in rows[p]:
            row = dict(raw,calls=[combine(a,b,rule) for a,b in zip(raw['base'],raw['calls'],strict=True)])
            for edge in changes(row,extra_ms):
                transitions['n'] += 1
                transitions['last'] += int(edge['latest'])
                transitions['back'] += int(edge['latest'] and edge['q']==0)
            group.append(row)
        values = windows(group,4,extra_ms)
        cells[p] = values['pass_both']
        detail[p] = {k:values[k] for k in ('denominators','timely','excluded','ambiguous')}
        overall.extend(group)
    result = windows(overall,4,extra_ms)
    check(result['n']==25920 and transitions['n']==2594,'population')
    return dict(passes=sum(map(len,cells.values())),profile_passes=cells,profiles=detail,
                timely=sum(result['timely']),wrong=sum(result['excluded']),
                false_routine=sum(row[0] for row in result['confusion'][1:]),
                false_active=sum(result['confusion'][0][1:6]),
                unknown=sum(result['ambiguous']),benign=result['benign'],transitions=dict(transitions))


def replay(archive,mode):
    path = HERE/(mode+'91_trace.json')
    latest = read(HERE/(mode+'91_result.json'))
    log = read(path)
    check(sha(path)==latest['trace'] and log['mode']==mode and
          log['methods']==audit91.METHODS,'changed inputs')
    rows = {p:[] for p in PROFILES}
    for r,(rid,obs) in zip(archive,log['runs'][36:],strict=True):
        check(r['run_id']==rid,'order')
        row = timeline(r,DENSE,[(v[0],v[3]) for v in obs])
        row['base'] = [v[1] for v in obs]
        rows[r['profile']].append(row)
    result = {str(dt):{k:score(rows,rule,dt) for k,rule in RULES.items()} for dt in EXTRAS}
    prior = latest['r06']['transition']
    same = result['0']['unchanged']
    check(same['timely']==sum(prior['cut']['timely']) and same['passes']==prior['cut_passes'] and
          same['transitions']['last']==prior['transitions']['all']['latest'],'baseline')
    return dict(trace=latest['trace'],additional_ms=result)


def main(root,flags):
    check(flags in ([],['--write']),'flags')
    archive = runs(root,'r06')
    dest = HERE/'confirm91.json'
    result = {mode:replay(archive,mode) for mode in ('clean','loss','delay','jitter','joint','burst')}
    if flags:
        write(dest,result)
    else:
        check(result==read(dest),'aggregate changed')
    for mode,d in result.items():
        r = d['additional_ms']['0']['confirm01']
        print(mode,r['passes'],r['timely'],r['wrong'],r['false_routine'],r['unknown'],
              r['transitions']['last'],r['transitions']['back'],d['additional_ms']['1']['confirm01']['passes'])


if __name__=='__main__':
    main(Path(sys.argv[1]),sys.argv[2:])
