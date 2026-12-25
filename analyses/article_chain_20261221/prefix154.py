"""Retrospective stage 1 audit with frozen 132. No actions, no simulated receipt."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

import main150
import prefix150
import trial150
from trial150 import need, one, sha, event, tasks

PIN = "2488b408cabd7f623f60adab8477633c062230ff6a98dd6e77c11874beb66922"
HERE = Path(__file__).resolve().parent
LIMIT = 800_000_000
NEXT = 850_000_000


def observations(root, kind):
    stem = Path(root) / f'stage1_{kind}_20261225'
    archive, listing = str(stem)+'_evidence.zip', str(stem)+'_SHA256SUMS.json'
    if kind == 'trial':
        rows = list(trial150.read(trial150.load_zip(archive, listing)))
        need(trial150.summary(rows) == json.loads((HERE/'trial150.json').read_bytes()))
        return rows
    need(kind == 'main')
    data = main150.read_path(archive)
    main150.verified(data, Path(listing).read_bytes(), PIN)
    original = main150.scan(data)
    expected = json.loads((HERE/'main150.json').read_bytes())
    # JSON changes the pairs in main150.report from tuples to arrays.
    need(dict(json.loads(json.dumps(main150.report(original))),
              sha256_list=PIN, input_files=len(data)) == expected)
    by_key = {r['key']:r for r in original}
    result = []
    for run in json.loads(data['runs.json'])['runs']:
        def journal(prefix):
            name = one(k for k in data if k.startswith(run['run']+'/'+prefix) and k.endswith('.jsonl'))
            return [json.loads(line) for line in data[name].splitlines()]
        rec = journal('journals/recipient-')
        coord = journal('journals/coordinator')
        ctl = journal('loop/controller-')
        for b in run['blocks']:
            key = b['control']
            row = by_key.pop(key)
            block = one(r['block'] for r in coord if r['event']=='declare_block' and r['control']==key)
            actions, inputs, until = tasks(rec, coord, event(ctl,'decision',block))
            result.append(dict(control=key,cell=row['cell'],forecast=row['forecast'],
                               inputs=inputs,until=until,actions=actions))
    need(not by_key)
    return result


class Trace:
    def __init__(self, base):
        self.base = base
        self.rows = defaultdict(dict)

    def update(self, record):
        reply = self.base.update(record)
        self.rows[reply['task']][record['tick']] = reply
        return reply


def explain(rows):
    import live96
    import pilot132
    answers = []
    with live96.frozen.threadpool_limits(limits=1):
        for row in rows:
            # Only relative clocks and length; no reference, mode, role or outcome.
            pkt = prefix150.packet(row['until'], [lines for _,_,lines in row['inputs']])
            engine = Trace(live96.Stream())
            reply = pilot132.estimate(engine, pkt)
            group = []
            for t, ans in zip(pkt['tasks'],reply['tasks'],strict=True):
                need(t['task']==ans['task'] and ans['request_ns']==LIMIT)
                trace = engine.rows[ans['task']]
                first = trace[16]
                need(set(trace) == set(range(4,18 if row['until']>=NEXT else 17)))
                group.append(((ans['label'],ans['reason'],ans['possible']),
                              first['current'],first['interval'],first['reason'],
                              trace[17]['current'] if 17 in trace else None))
            answers.append(group)
    return answers


def score(rows, answers):
    need(len(rows) == len(answers) == 144)
    aggregate = defaultdict(Counter)
    causes = Counter()
    condition = defaultdict(Counter)
    compare = Counter()
    for r, group in zip(rows, answers, strict=True):
        high = r['forecast']['n'] >= 50
        need(high == (r['cell'] in ('c2','c4')))
        need(LIMIT <= r['until'] < 900_000_000)
        switched = {}
        for (role, label, events), (response, now, prior, why, follow) in zip(
                r['inputs'], group, strict=True):
            tag = 'A' if role == 'regular' else 'B_'+label
            count = sum(e['received_ns']<LIMIT for e in events)
            need(count == {'A':2,'B_active':5,'B_quiet':6}[tag])
            prediction, reason, phases = response
            need(all(type(k) is int and 0 <= k <= 6 for k in (now,prior)))
            need(follow is None or type(follow) is int and 0 <= follow <= 6)
            need((follow is not None) == (r['until']>=NEXT))
            need(why == ('immediate' if now == prior != 6 else
                         'no_followup' if follow is None else 'pending'))
            need(reason == ('immediate' if why=='immediate' else
                            'no_followup' if follow is None else
                            'uncertain' if follow == 6 else 'refreshed'))
            final = now if why=='immediate' else follow
            need(phases == (list(range(6)) if final in (None,6) else [final]))
            need(prediction == ('quiet' if phases==[0] else 'active' if len(phases)==1 else None))
            aggregate[tag][f'{prediction}/{reason}'] += 1
            condition[r['cell']+'/'+tag][str(prediction)] += 1
            causes[f'{tag}/{now}/{prior}/{why}/{follow}'] += 1
            need(role not in switched)
            switched[role] = 'switch_variant' if high and prediction=='active' else 'no_change'
        action = [switched[k] for k in ('regular','additional')]
        for mode in 'KPD':
            need(len(r['actions'][mode]) == 2 and
                 all(x in ('no_change','switch_variant') for x in r['actions'][mode]))
            compare[f'{mode}/same_block'] += int(action==r['actions'][mode])
            compare[f'{mode}/same_task'] += sum(x==y for x,y in zip(action,r['actions'][mode],strict=True))
    raw = [[x[0] for x in group] for group in answers]
    return dict(blocks=len(rows),answers_sha256=sha(json.dumps(raw,separators=(',',':')).encode()),
                by_reference=aggregate,by_condition=condition,
                initial_and_followup=causes,policy_agreement_before_receipt=compare)


def run(root, frozen):
    prefix150.verify(frozen)
    report = {}
    for kind in ('main','trial'):
        rows = observations(root,kind)
        answers = explain(rows)
        if kind == 'trial':
            need(prefix150.assess(rows,[[x[0] for x in group] for group in answers])
                 == json.loads((HERE/'prefix150.json').read_bytes()))
        report[kind] = score(rows,answers)
    return dict(plan=trial150.PLAN,main_list=PIN,trial_list=trial150.LIST,results=report)


if __name__ == '__main__':
    text = json.dumps(run(*sys.argv[1:3]), indent=2, sort_keys=True)+'\n'
    filename = HERE/'prefix154.json'
    if sys.argv[3:]==['--write']:
        with filename.open('x',encoding='utf-8',newline='\n') as f:
            f.write(text)
    else:
        need(len(sys.argv)==3 and text==filename.read_text('utf-8'))
    print('matched',sha(text.encode()))
