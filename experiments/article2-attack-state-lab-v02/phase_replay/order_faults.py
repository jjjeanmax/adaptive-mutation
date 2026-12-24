"""Counterfactual input degradation of the pinned r06 sequence replay."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
from phase_replay.order_check import GRID, PROFILES, SOURCES, targets, runs, check, write, load
from phase_replay.order_fit import frames
from phase_observations import observe


def degrade(record, condition):
    # Phase labels and job plan never enter this transformation.
    events = sorted(record['events'], key=lambda e:e['received_s'])
    flags = [dict(SOURCES) for _ in GRID]
    if condition=='reported_gap':
        for i in range(9,len(GRID),10):
            flags[i]['http'] = False
    selected = []
    for i, original in enumerate(events):
        if condition=='silent_loss' and i%10==9:
            continue
        event = dict(original)
        if condition=='late':
            event['received_s'] += .050
        if condition=='payload' and event['source']=='http':
            event['bytes'] *= 2
        if (condition=='reported_gap' and event['source']=='http'
                and any(GRID[i-1]<=event['received_s']<GRID[i] for i in range(9,len(GRID),10))):
            continue
        selected.append(observe(event))
    return selected,flags


def audit(records, condition, model, settings):
    counts = [[0]*7 for _ in range(6)]
    reasons = Counter()
    clear_negative = 0
    for r in records:
        observed,flags = degrade(r,condition)
        decisions = [model.score(x, reason) for x,reason in frames(observed,settings,sources=flags)]
        for d,(truth,_) in zip(decisions,targets(r,GRID)):
            reasons[d.reason]+=1
            q = d.possible[0] if len(d.possible)==1 else 6
            counts[truth][q] += 1
            clear_negative += int(r['scenario']==0 and 0<q<6)
    return dict(correct=sum(row[q] for q,row in enumerate(counts)),
                excluded=sum(sum(row[:6])-row[q] for q,row in enumerate(counts)),
                ambiguous=sum(row[6] for row in counts), confusion=counts,
                s0_false_active=clear_negative, reasons=dict(reasons))


def trial(root):
    model, settings = load()[0]['ordered']
    held = runs(root,'r06')
    original = json.loads((HERE/'order_result.json').read_bytes())
    result={}
    for condition in ('intact','reported_gap','silent_loss','late','payload'):
        result[condition]={}
        for profile in PROFILES:
            data=audit([r for r in held if r['profile']==profile],condition,model,settings)
            if condition=='intact':
                check(original[profile]['methods']['ordered']['all']['confusion']==data['confusion'],
                      'intact replay')
            check(data['correct']+data['excluded']+data['ambiguous']==8640,'all windows')
            result[condition][profile]=data
        print(condition,[sum(r[k] for r in result[condition].values())
                        for k in ('correct','excluded','ambiguous','s0_false_active')],flush=True)
    head, cfg = load()[0]['without_size']
    for mode in ('intact','payload'):
        values = {p:audit([r for r in held if r['profile']==p],mode,head,cfg) for p in PROFILES}
        for p,row in values.items():
            check(row['confusion']==original[p]['methods']['without_size']['all']['confusion'],
                  'hidden byte sensitivity')
        result['no_size_'+mode] = values
    check(result['no_size_intact']==result['no_size_payload'], 'byte control')
    return result


if __name__ == '__main__':
    data=trial(Path(sys.argv[1]))
    if len(sys.argv)>2:
        write(Path(sys.argv[2]),data)
    else:
        check(data==json.loads((HERE/'fault_result.json').read_bytes()),'changed results')
