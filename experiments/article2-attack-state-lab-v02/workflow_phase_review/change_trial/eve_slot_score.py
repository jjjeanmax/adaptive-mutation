"""Paired effects of destination evidence on the same blinded operations."""
from collections import Counter
import json
from pathlib import Path
import sys
from . import eve_blind_score as blind, eve_slot as trial, run
from ..evaluate import require
from ..relation import PHASES


ROOT = Path(__file__).with_name('eve_slot_measured')
HASHES = {
    'calls.jsonl': 'dbc275e35aae41766ed76d940f0ee74e33fe78e1a7746227079eb31ebb3bc3ae',
    'final.jsonl': 'c3f3f09c9365e53d7126546bfb6e71e6e122b8c53a38f93ffc5196c4418b8699',
    'frozen.json': 'ad396ef6e7ddf16a636fbb4500c317f44014f46a5b2667b7d694a269ca3688cc',
    'journal.jsonl': 'ff46d8c8ecf5b258aee471880449152de8ddbe65c7ee1fc6eb9a4b3d783ec055',
    'permissions.jsonl': 'cfcb2dc27ffcf3396f34ae26b485c24224873275cf73c08c3f9dde22e21bc5a8',
    'predictions.jsonl': 'a999bfd20daef1333cc4f43791872bdbe46ccff7d2dc83add5baf21e684e050d',
    'public.json': '4b3887bae0e5fa4fbd9f559870a051d94f11282051fe08eedbcdced72047b354',
    'reader.jsonl': '09be7d72674ae7a67bc219670def47a060ca663e821df1dc7c52a874f82af3e3',
    'truth.jsonl': 'a908779fcb532ffa3ec8df71671fb78fea8a5f08bcf63cdc1992f6a1990701f8',
}


def load():
    return blind.load(ROOT,HASHES)


def audit(rows, grants, final):
    transitions = Counter()
    types = ('both','gain','loss','neither')
    by_phase = {p:Counter() for p in PHASES}
    matches = 0
    for row in rows:
        token = row['operation']
        registered = grants[token]
        actual = final[token]
        require(all(registered[k]==actual[k] for k in trial.blind.SCOPE)
                and actual['slot'] in (registered['approved'],registered['alternate'])
                and actual['stored_bytes']>0, 'wrong register or final destination')
        fact = 'as_registered' if registered['approved']==actual['slot'] else 'different_destination'
        matches += int(row['destination']==fact)
        target = [row['label']]
        a = row['hypothesis']==target and row['in_time']
        b = row['slot_hypothesis']==target and row['in_time']
        outcome = {(True,True):'both', (False,True):'gain', (True,False):'loss', (False,False):'neither'}
        transitions[outcome[a,b]] += 1
        if len(row['slot_hypothesis'])==1:
            stats = by_phase[row['slot_hypothesis'][0]]
            stats['predictions'] += 1
            stats['correct'] += int(row['slot_hypothesis']==target)
    return dict(**blind.summarize(rows, methods=(*blind.METHODS,'slot_hypothesis'),focus='slot_hypothesis'),
                destination_matches_final=matches,
                same_task_comparison={k:transitions[k] for k in types},
                correct_given_slot_prediction={k:dict(stats) for k,stats in by_phase.items() if stats})


def late_calls(data):
    late = []
    for r in data['predictions']:
        delay = r['received_ns']-r['start_ns']
        if delay <= trial.blind.s.BUDGET:
            continue
        longest, idx = max((c['arrived_ns']-c['sent_ns'], i) for i,c in enumerate(data['calls'],1)
                           if r['start_ns']<=c['sent_ns']<=c['arrived_ns']<r['tick_ns'])
        late.append(dict(operation=r['operation'], delay_ns=delay, longest_call_line=idx,
                         peer=data['calls'][idx-1]['peer'], elapsed_ns=longest))
    return late


def score(data):
    groups = blind.evaluate(data,protocol=trial)
    grants = {r['operation']:r for r in data['permissions']}
    final = {r['operation']:r for r in data['final']}
    require(len(grants)==len(final)==384 and len({r[k] for r in grants.values()
            for k in ('approved','alternate')})==768,'reused or incomplete registry')
    return dict(plan=trial.PLAN,collector='76c360f731bf6ba3debd0e3eda9569f8a068a15c',pins=HASHES,
                scope='programmed relationship to storage location, no corporate incident labels',
                budget_ns=trial.blind.s.BUDGET,late=late_calls(data),
                blocks={k:audit(rows,grants,final) for k,rows in groups.items()})


if __name__ == '__main__':
    report = score(load())
    if sys.argv[1:]==['--verify']:
        require(blind.equal(report,run.parse((ROOT/'summary.json').read_bytes())), 'slot replay changed')
        print('slot comparison reproduced')
    else:
        print(json.dumps(report,indent=2,sort_keys=True))
