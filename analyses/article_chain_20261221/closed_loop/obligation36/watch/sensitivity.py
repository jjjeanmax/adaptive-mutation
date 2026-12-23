"""Post-hoc relabelling of sensor inputs only. No new events or virtual machines."""
from collections import Counter
from copy import deepcopy
import json

from verify import AGE, HERE, SEALS, archives, check, pins, replay, decide, usable, verify_events
from watchdog import score


def perturb(row, size, event):
    """Exchange pseudonyms independently in two observations of a pair of files."""
    item = deepcopy(row)
    sensor = item['witness']
    a,b = sensor['sizes']
    if size:
        sensor['sizes'][a],sensor['sizes'][b] = sensor['sizes'][b],sensor['sizes'][a]
    if event:
        sensor['changed'] = [{a:b,b:a}[c] for c in sensor['changed']]
    return item


def sensitivity(name):
    sessions, db = archives(name, base=HERE, seals=SEALS, sources=pins)
    all_rows = replay(sessions, db, observer=decide, consumer=usable)
    results = {}
    for trial,(size,event) in {'clean':(0,0),'event':(0,1),'size':(1,0),'shared':(1,1)}.items():
        counts = {rule:Counter() for rule in ('both','size')}
        for i,(spec,frames,refs,acks) in enumerate(sessions):
            if spec[3] != 'normal':
                continue
            for v,(frame,ref,ack) in enumerate(zip(frames,refs,acks)):
                verify_events(spec[3],frame,ref,db[2])
                for j,row in enumerate(frame['rows']):
                    result = all_rows[4*i+2*v+j]
                    if ack['applied']-frame['begin'] >= AGE:
                        for counter in counts.values():
                            counter['late'] += 1
                        continue
                    observation = perturb(row,size,event)
                    pred = score(row['key'],observation,frame['begin'],frame['tick'],exercise=True)
                    if trial == 'clean':
                        check(pred == result['answers'], 'counterfactual baseline')
                    q = result['labels'][0]
                    for rule,counter in counts.items():
                        answer = pred[rule]
                        counter['right' if [q] == answer else 'excluded' if q not in answer else 'open'] += 1
        check(all(sum(c.values()) == 600 for c in counts.values()), 'count with late packets')
        results[trial] = counts
    return results


if __name__ == '__main__':
    for node in SEALS:
        print(node, json.dumps(sensitivity(node), sort_keys=True))
