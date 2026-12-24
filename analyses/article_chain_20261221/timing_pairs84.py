"""Paired timing differences by recorded family, descriptive only."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from phase_replay.order_check import load, check, PROFILES, runs
from phase_replay.order_fit import frames
from phase_replay.rank_delivery import summarize, validate, predictions
from phase_replay.background_check import frozen, PIN, frames as other_frames


def compare(root):
    p = LAB/'phase_replay'
    trials = runs(root,'r06')
    a = json.loads((p/'delivery_trace.json').read_bytes())['runs']
    b = json.loads((p/'background_trace.json').read_bytes())['runs']
    ref_a = json.loads((p/'delivery_result.json').read_bytes())
    ref_b = json.loads((p/'background_result.json').read_bytes())
    old = load()[0]['ordered']
    new = frozen(PIN)['background']
    deltas = {key:defaultdict(Counter) for key in PROFILES}
    sizes = Counter()
    for trial,(id1,x),(id2,y) in zip(trials,a,b,strict=True):
        check(id1==id2==trial['run_id'],'not paired')
        validate(x,predictions(trial,*old,frames))
        validate(y,predictions(trial,*new,other_frames))
        profile,f = trial['profile'],trial['family']
        sizes[profile,f]+=1
        for direction,trace in ((-1,x),(1,y)):
            score = summarize([(trial,trace)])
            row = deltas[profile][f]
            row['transitions_250ms'] += direction*score['delivered_250ms_before_next']
            row['timely'] += direction*sum(score['timely_same_state'])
            row['excluded'] += direction*sum(score['excluded'])
            for q,n in enumerate(score['timely_same_state']):
                row['timely_q'+str(q)] += direction*n
    check(set(sizes.values())=={2} and len(sizes)==108,'different family size')
    result = {}
    for profile,rows in deltas.items():
        check(len(rows)==36,'wrong population')
        result[profile] = {}
        for label in sorted(next(iter(rows.values())).keys()):
            v = sorted(row[label] for row in rows.values())
            result[profile][label] = dict(positive=sum(x>0 for x in v), zero=v.count(0),
                 negative=sum(x<0 for x in v),net=sum(v),ordered_deltas=v)
        first,second = ref_a[profile],ref_b[profile]['timing']
        check(result[profile]['timely']['net']==sum(second['timely_same_state'])-
              sum(first['timely_same_state']),'timely mismatch')
        check(result[profile]['transitions_250ms']['net']==second['delivered_250ms_before_next']-
              first['delivered_250ms_before_next'],'transition mismatch')
    return result


if __name__=='__main__':
    data = compare(Path(sys.argv[1]))
    for profile,stats in data.items():
        print(profile,{k:tuple(v[field] for field in ('positive','zero','negative','net'))
                       for k,v in stats.items() if k in ('timely','transitions_250ms','excluded','timely_q3','timely_q5')})
    path = HERE/'timing_pairs84.json'
    if sys.argv[2:]==['--write']:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=1)
            f.write('\n')
    else:
        check(data==json.loads(path.read_bytes()),'changed timing pairs')
