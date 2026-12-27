"""Пересчёт 245Б. Эталон выводится из выходов после десяти изменений."""
from base64 import b64decode
from collections import Counter, defaultdict
from itertools import combinations
import json
from statistics import median
import sys
import zlib

import live245b as x
from live245b import require

OUT = x.HERE / 'score245b.json'


def effect(base, outputs):
    require(type(base) is int and len(outputs) == 10)
    require(all(type(v) is int for v in outputs))
    slopes = []
    for lo, hi in zip(outputs[::2], outputs[1::2]):
        require(base - lo == hi - base and hi - base in (0, 1))
        slopes.append(hi - base)
    require(sum(slopes) == 1)
    return 1 + slopes.index(1)


def table(xs):
    items = sorted(xs)
    n = len(items)
    return dict(n=n, median=median(items), p95=items[(95*n-1)//100],
                minimum=items[0], maximum=items[-1])


def bound(keys):
    groups = defaultdict(Counter)
    for k, target in keys:
        groups[k][target] += 1
    return dict(n=len(keys), unique=len(groups), mixed=sum(len(v)>1 for v in groups.values()),
                max_hits=sum(max(c.values()) for c in groups.values()))


def details(count, field, match, truth, valid):
    count['n'] += 1
    count['right_field'] += int(field == truth)
    count['no_field'] += int(field == 0)
    count['wrong_field'] += int(field != 0 and field != truth)
    count['right_match'] += int(match == valid)
    count['no_match'] += int(match == 0)
    count['false_allow'] += int(match == 1 and valid == -1)
    count['false_disagree'] += int(match == -1 and valid == 1)
    count['both_correct'] += int(field == truth and match == valid)
    count['wrong_name_right_agreement'] += int(field not in (0, truth) and match == valid)


def timed(arm, available, previous, baseline, times, count, field, match, truth, valid):
    start, begin, ready, use, end = [arm[t] for t in ('start','begin','ready','use','finish')]
    require(available <= previous <= start <= begin <= ready <= use <= end)
    times['to_read'].append(begin-start)
    times['to_use'].append(use-start)
    times['added_to_use'].append(use-start-baseline)
    r = arm['reply']
    if r is None:
        return end
    issued, got = r['issued'], r['got']
    require(start <= r['recv'] <= issued <= got)
    require(list(r['answer']) == [field, match])
    if r['polled'] is None:
        require(got <= begin)
    elif r['polled'] is True:
        require(ready <= got <= use)
    else:
        require(r['polled'] is False and got >= end)
    times['to_emit'].append(issued-start)
    times['to_receive'].append(got-start)
    times['to_receive_from_history'].append(got-available)
    passed = got < use and got-start < x.LIMIT
    fit = got-start < min(baseline, x.LIMIT)
    count['n'] += 1
    count['before_read'] += int(got < begin)
    count['emitted_before_use'] += int(issued < use)
    count['missed_issued'] += int(issued < use <= got)
    count['late_receive'] += int(got >= use)
    count['over_limit'] += int(got-start >= x.LIMIT)
    count['timely'] += int(passed)
    count['timely_right_field'] += int(passed and field == truth)
    count['timely_right_match'] += int(passed and match == valid)
    count['timely_both'] += int(passed and field == truth and match == valid)
    count['timely_wrong_field'] += int(passed and field not in (0,truth))
    count['timely_wrong_match'] += int(passed and match not in (0,valid))
    count['timely_unknown_field'] += int(passed and field == 0)
    count['timely_unknown_match'] += int(passed and match == 0)
    count['fit_emission'] += int(issued-start < min(x.LIMIT, baseline))
    count['fit_receipt'] += int(fit)
    count['fit_both'] += int(fit and field == truth and match == valid)
    return max(got, end)


def score(data, probe=False):
    require(data['pins'] == x.pins() == json.loads(x.LOCK.read_bytes()))
    counts, time_counts = defaultdict(Counter), defaultdict(Counter)
    intervals = defaultdict(lambda: defaultdict(list))
    strata = defaultdict(list)
    roles, witnesses = {}, set()
    blocks = defaultdict(list)
    previous = 0
    for entry, r in zip(x.design(probe), data['rows'], strict=True):
        rep, n, state, actual, _, role = entry
        require((r['rep'],r['n'],r['state'],r['role']) == (rep,n,state,role))
        arms, key = r['arms'], r['key']
        require(tuple(key) not in witnesses and tuple(key[2:]) == (17,211,3))
        witnesses.add(tuple(key))
        require(r['seal'] == x.seal(arms))
        require(r['values'] == [37]*5 and r['amounts'] == [74]*2)
        require(all(a['total']==185 and a['base']==37 for a in arms.values()))
        truth = effect(arms['control']['base'], r['changed'])
        require(truth == actual)
        owner_key, allowed, stamped = r['owner']
        require(owner_key == key and allowed in x.FIELDS)
        require(previous <= stamped <= r['origin'] <= r['stamps'][0]
                <= r['stamps'][1] <= r['available'])
        valid = 1 if allowed == truth else -1
        require(len(r['raw']) == 2 and all(k == key for k, _, _ in r['raw']))
        require([slot for _, slot, _ in r['raw']] == [1,2])
        require(sorted(i for _,_,p in r['raw'] for i in p) == [i for i in x.FIELDS if i != truth])
        adds, doc = x.observe(r['raw'], [key,allowed], state)
        require([adds,doc] == [r['adds'],r['approval']])
        field, match = x.model.predict(key,r['adds'],r['approval'])
        for group in ('all', str(state)):
            details(counts[group], field, match, truth, valid)
        require(r['order'] == (['remote','direct','control'] if rep else ['control','direct','remote']))
        control = arms['control']
        require(control['reply'] is None)
        baseline = control['use']-control['start']
        intervals[str(n)]['history'].append(r['available']-r['origin'])
        last = r['available']
        for label in r['order']:
            arm = arms[label]
            require((arm['reply'] is None) == (label=='control'))
            if label != 'control':
                require((arm['reply']['polled'] is None) == (label=='direct'))
            name = f'{n}_{label}'
            single = Counter()
            last = timed(arm,r['available'],last,baseline,intervals[name],single,
                         field,match,truth,valid)
            if label != 'control':
                for g in (name, f'{name}_{state}', label):
                    time_counts[g].update(single)
        require(last <= r['fixed'] < r['end'])
        previous = r['end']
        # Только допустимые признаки. Убраны псевдонимы, часы и условия плана.
        old = (n, tuple(r['amounts']), tuple(key[2:]))
        current = (old, (doc[0]==key,doc[1]) if doc else ())
        enhanced = (current, tuple((k==key,s,tuple(p)) for k,s,p in adds))
        for prefix in (['all','clean'] if state==0 else ['all']):
            strata[prefix+'_role'].append((enhanced,role))
            strata[prefix+'_field_current'].append((current,truth))
            strata[prefix+'_field_history'].append((enhanced,truth))
            strata[prefix+'_match_current'].append((current,valid))
            strata[prefix+'_match_history'].append((enhanced,valid))
            strata[prefix+'_field_old'].append((old,truth))
        if state == 0:
            blocks[rep,n,role].append((truth,allowed,field,match,current,enhanced[1]))
        identity = (rep,n,state,truth,allowed,role)
        require(identity not in roles)
        roles[identity] = (enhanced,field,match)
    comparisons = Counter()
    if not probe:
        for ident, facts in roles.items():
            if ident[-1] == 0:
                comparisons['role_pairs'] += 1
                comparisons['same_role_inputs_and_answers'] += int(roles[(*ident[:-1],1)]==facts)
        for group in blocks.values():
            require(len(group) == 25)
            for a,b in combinations(group,2):
                if a[1] == b[1] and a[0] != b[0]:
                    comparisons['fixed_permit'] += 1
                    comparisons['same_current'] += int(a[4]==b[4])
                    comparisons['different_field'] += int(a[2]!=b[2])
                    comparisons['different_match_fixed_permit'] += int(a[3]!=b[3])
                if a[0] == b[0] and a[1] != b[1]:
                    comparisons['fixed_field'] += 1
                    comparisons['same_evidence'] += int(a[5]==b[5])
                    comparisons['same_field'] += int(a[2]==b[2])
                    comparisons['different_match_fixed_field'] += int(a[3]!=b[3])
    return dict(n=len(data['rows']), decisions=counts, timely=time_counts,
                durations_ns={k:{m:table(xs) for m,xs in d.items()} for k,d in intervals.items()},
                comparisons=comparisons, bounds={k:bound(v) for k,v in strata.items()})


def result():
    data = json.loads(zlib.decompress(b64decode(x.DEST.read_bytes().strip(), validate=True)))
    return dict(score(data), archive=x.digest(x.DEST), lock=x.digest(x.LOCK),
                sqlite=data['sqlite'], python=data['python'])


if __name__ == '__main__':
    require(sys.argv[1:] in ([], ['--write']))
    data = result()
    if sys.argv[1:]:
        with OUT.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(data, f, indent=2, sort_keys=True)
            f.write('\n')
    else:
        require(data == json.loads(OUT.read_bytes()))
    print('Проверено', data['n'], 'операций. SHA-256', x.digest(OUT))
