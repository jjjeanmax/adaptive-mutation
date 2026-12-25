"""Evaluate the previously committed first-cut joint-history comparison."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import json
import sys

import joint169 as j
from joint169 import TP, BP, FP, base, check, pc, HERE, VIEWS, SEPARATE, JOINT
from score148 import decisions

FILE = HERE/'joint169.json'


def contrast(subset, grouping, states):
    """Within exact baseline cells count TP x BP and disjoint collisions."""
    by = defaultdict(lambda: [Counter(), Counter()])
    for k, y in subset.items():
        by[k[0], grouping[k]][y][states[k]] += 1
    counts, signed = Counter(), Counter()
    cells = Counter()
    for (org, _), (b,t) in by.items():
        if not b or not t:
            continue
        cells['mixed'] += 1
        counts['disjoint_before'] += min(sum(b.values()), sum(t.values()))
        counts['disjoint_after'] += sum(min(t[x], b[x]) for x in t)
        good, bad = t[SEPARATE]*b[JOINT], t[JOINT]*b[SEPARATE]
        signed[org] += good-bad
        counts['higher'] += good
        counts['lower'] += bad
        counts['all'] += sum(b.values()) * sum(t.values())
        cells['ordered'] += bool(good or bad)
        if set(b) | set(t) <= {SEPARATE, JOINT}:
            counts['comparable_pairs'] += sum(b.values())*sum(t.values())
        else:
            check(len(set(b) | set(t))==1, 'profile contains different eligibility')
    result = {k:counts[k] for k in ('all','higher','lower','comparable_pairs',
                                    'disjoint_before','disjoint_after')}
    result.update(equal=counts['all']-counts['higher']-counts['lower'],
                  mixed_cells=cells['mixed'], ordered_cells=cells['ordered'],
                  better=sum(n>0 for n in signed.values()), worse=sum(n<0 for n in signed.values()),
                  tied=sum(n==0 for n in signed.values()))
    result['passed'] = result['higher'] > result['lower'] and result['better'] > result['worse']
    return result


def meets(part, old):
    for group in ('tp','bp'):
        right, wrong, unknown = part[group]
        if (right <= old[group][0] or wrong > old[group][1] or
            right*5 < 4*(right+wrong+unknown) or wrong*20 > right+wrong+unknown):
            return False
    return True


def view(sub, keys, codes, values, answers, i):
    baseline = {k:answers[k][0] for k in sub}
    clean = {k:answers[k][1] for k in sub}
    pred = {k:answers[k][i+1] for k in sub}
    states = {k:values[k][i].state for k in sub}
    cells = {k:(keys[k],codes[k][0],values[k][i].counts) for k in sub}
    paired = contrast(sub, cells, states)
    initial = base.groups_report(base.group_counts(sub,cells))
    final = base.groups_report(base.group_counts(sub,{k:(cells[k],states[k]) for k in sub}))
    check(initial['pairs']==paired['disjoint_before'] and final['pairs']==paired['disjoint_after'],
          'different pair counts')
    expected = decisions(baseline,sub,baseline)['decisions']
    metrics = decisions(pred,sub,baseline)
    levels = {label:[sum(y==z and states[k]==s for k,y in sub.items()) for s in range(4)]
              for label,z in (('tp',1),('bp',0))}
    eligible = {k:y for k,y in sub.items() if states[k] in (SEPARATE,JOINT)}
    changed = {k:y for k,y in sub.items() if pred[k]!=baseline[k]}
    result = dict(state_counts=levels, before=initial, after=final, paired=paired,
                  decisions=metrics, versus_full=decisions(pred,sub,clean),
                  eligible=len(eligible), eligible_orgs=len({k[0] for k in eligible}),
                  changed_orgs=len({k[0] for k in changed}),
                  decision_pass=meets(metrics['decisions'],expected))
    check(sum(map(sum,levels.values()))==len(sub) and metrics['changed']==len(changed),
          'partition error')
    # No narrowing when the old classification was already unambiguous.
    check(all(baseline[k]==pc.BOTH for k in changed), 'unexpected flip')
    # If omitted events are known, keep both explanations whenever the pair
    # could be latent. An observed earlier joint occurrence survives deletion.
    guarded = {k:pred[k] if states[k]==JOINT else baseline[k] for k in sub}
    check(all(guarded[k] & clean[k] == clean[k] for k in sub), 'guard lost an answer')
    result['known_omission_vs_full'] = decisions(guarded,sub,clean)
    return result


def score(keys, codes, values, answers, rates, labels):
    check(keys.keys()==codes.keys()==labels.keys() and rates.keys()==answers.keys()==values.keys(),
          'case keys')
    previous = json.loads((HERE/'score148.json').read_bytes())
    out = {}
    for side in ('control','test'):
        chosen = [k for k in values if base.sample(k[0])==side]
        grades = Counter(labels[k] for k in chosen)
        check(grades==previous[side]['grades'], 'cohort drift')
        sub = {k:int(labels[k]==TP) for k in chosen if labels[k]!=FP}
        baseline = {k:answers[k][0] for k in sub}
        old = decisions(baseline,sub,baseline)['decisions']
        check(old==previous[side]['metrics']['context']['decisions'], '148 verdicts changed')
        check(all(baseline[k]==pc.verdict(*rates[k][:2]) for k in sub), 'guard mismatch')
        data = {tag:view(sub,keys,codes,values,answers,i) for i,tag in enumerate(VIEWS)}
        out[side] = dict(n=len(sub), orgs=len({k[0] for k in sub}), grades=grades,
                         control=old, views=data)
    return dict(results=out, source=base.SHA, forecasts=json.loads(j.LOCK.read_bytes())['forecasts'],
                rank_pass=all(v['views']['full']['paired']['passed'] for v in out.values()),
                decision_pass=all(v['views']['full']['decision_pass'] for v in out.values()),
                phase_validation=None)


if __name__ == '__main__':
    check(sys.argv[2:] in ([], ['--write']), 'unexpected arguments')
    result = score(*j.run(Path(sys.argv[1])))
    text = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if sys.argv[2:]:
        with FILE.open('x',encoding='utf-8',newline='\n') as f:
            f.write(text)
    check(FILE.read_text(encoding='utf-8') == text, 'score drift')
    print(sha256(text.encode()).hexdigest())
