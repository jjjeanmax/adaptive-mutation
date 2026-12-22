"""Post-hoc sensitivity to a service-side observation. No new timestamps or labels."""
from collections import Counter
import json
import sys
from pathlib import Path
import audit_command as a
from fixture import check

sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'experiments'/'article2-attack-state-lab-v02'))
from workflow_phase_review.task_command import compare_launch
sys.path.pop(0)


def report():
    data = a.load()
    rows = a.reconcile(data)
    scores = {}
    for trial in ('original','service_copy','common_parent_fault'):
        counts = {name:Counter() for name in ['all', *a.d.CASES, *a.m.PHASES]}
        for i, row in enumerate(rows):
            prefix = data['calls'][i*7:i*7+4]
            stamps, facts = a.r.window(prefix)
            service = prefix[2]['reply']['answer']
            frame = data['issued'][i]
            check(stamps[2]['arrived'] < frame['tick'])
            # Same original execution row as the queue, not a third independent system.
            parent = service['parent']
            if trial == 'common_parent_fault':
                # Replay a failure upstream of both queue and service representations.
                parent = facts['queue']
            status = compare_launch(facts['sent'], facts['queue'], parent)
            answer = row['result']['joint']
            if trial != 'original' and status != 'matched_command':
                answer = list(a.m.PHASES)
            target = row['truth']
            for name in ('all',row['case'],target):
                counts[name].update(n=1, correct=int(answer==[target]), excluded=int(target not in answer),
                                    widened=int(answer!=row['result']['joint']),
                                    ambiguous=int(len(answer)>1), full=int(len(answer)==6))
        scores[trial] = counts
    check(scores['original']['all']['excluded'] == scores['common_parent_fault']['all']['excluded'] == 500)
    check(scores['service_copy']['all']['excluded'] == 300)
    check(all(counts['all']['correct'] == 800 for counts in scores.values()))
    return scores


if __name__ == '__main__':
    data = report()
    path = a.r.BASE/'parent.json'
    if sys.argv[1:] == ['--write']:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=2)
            f.write('\n')
    else:
        check(data == json.loads(path.read_bytes()))
    for mode,cells in data.items():
        print(mode,cells['all'],cells['common_fault'])
