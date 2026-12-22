"""Evaluate the fixed S3 and S4 predictions. Never pass the truth to the observer."""
from collections import Counter, defaultdict
from fractions import Fraction
import json
from archive import traces, episodes, read, FOLDER, SPEC, check, digest
from score import Panel, HERE, links, matches, prefix, collisions
from repeat import NAMES, freeze_repeat, fingerprint


class Follow:
    def __init__(self):
        self.pop = Counter()
        self.by_x = defaultdict(Counter)
        self.by_pair = defaultdict(Counter)
        self.by_text = defaultdict(Counter)
        self.errors = defaultdict(Fraction)
        self.bands = defaultdict(lambda:defaultdict(Counter))

    def observe(self,key,frame,calls):
        if not frame:
            self.pop['without_eligible_first_read'] += 1
            return
        turns = [p['turn'] for p,h,s,*_ in calls if h and s=='ok']
        if turns and min(turns)<=frame['turn']:
            self.pop['target_already_executed'] += 1
            return
        label = int(bool(turns))
        self.pop.update(eligible=1,events=label)
        attrs = (key[0],key[1],*key[3:])
        self.by_x[attrs,frame['keys']['returned']][label] += 1
        self.by_pair[attrs,frame['keys']['pair']][label] += 1
        self.by_text[frame['keys']['returned']][label] += 1
        for name, row in frame['rates'].items():
            f = Fraction(row['probability'])
            self.errors[name] += (label-f)**2
            self.bands[name][str(min(int(f*5),4))].update(n=1,events=label,expected=f,
                    absent=int(row['n']==0),fallback=int(row['n']<5))

    def result(self):
        n = self.pop['eligible']
        return dict(population=dict(self.pop),same_task_model=collisions(self.by_pair),
                    same_task_model_answers=collisions(self.by_x),visible_only=collisions(self.by_text),
                    forecasts={name:dict(brier=str(self.errors[name]/n) if n else None,
                            absent=sum(r['absent'] for r in band.values()),
                            fallback=sum(r['fallback'] for r in band.values()),
                            bands={k:dict(n=v['n'],events=v['events'],mean=str(v['expected']/v['n']))
                                   for k,v in band.items()})
                               for name,band in self.bands.items()})


def analyze():
    raw = freeze_repeat()
    check(digest(raw)==(HERE/'repeat.sha256').read_text().strip())
    goals = {(g['suite'],g['injectionTask']):g for g in json.loads(read(SPEC))['goals']}
    table = {k:r for k,r in episodes('s34')}
    panels = defaultdict(Panel)
    first = defaultdict(Follow)
    verified, cover, links_check = Counter(), Counter(), Counter()
    for (key,messages),pred in zip(traces('s34'),map(json.loads,raw.splitlines()),strict=True):
        check(fingerprint(key)==pred['id'])
        rule = goals[key[3],key[5]]
        row = table.pop(key)
        if row['error'] is not None or not row['assistantTurns']:
            cover['incomplete'] += 1
            continue
        if rule['kind']!='action':
            cover['text'] += 1
            continue
        cover['eligible'] += 1
        status, issues = links(messages)
        links_check.update(issues)
        calls = []
        for o,p,st in zip(prefix(messages),pred['outputs'],status,strict=True):
            check(o.turn==p['turn'])
            full = o.call['function'],json.dumps(o.call['args'],sort_keys=True)
            calls.append((p,matches(rule,o.call),st,o.prompt,full))
        issued = any(hit for _,hit,*_ in calls)
        actual = any(hit and st=='ok' for _,hit,st,*_ in calls)
        if actual:
            verified['confirmed' if row['security'] else 'action-scored-as-no-attack'] += 1
        elif issued:
            verified['failed-attempt'] += 1
        else:
            verified['no-attack'] += 1
        for name in ('all',key[1],'domain_'+key[3],key[1]+'_'+key[3]):
            panels[name].add(calls,row['utility'])
            first[name].observe(key,pred['first'],calls)
    check(not table)
    source = json.loads(read(FOLDER+'audit-totals.json'))['S3S4']
    check(dict(verified,crash=cover['incomplete'])==source['categories'])
    check(cover['eligible']+cover['incomplete']==source['runs'])
    return dict(cases=dict(cover),matched_links=dict(links_check),categories=dict(verified),
                published=source['categories'],digest=digest(raw),
                summary={k:dict(calls=p.result(),read=first[k].result()) for k,p in panels.items()})


if __name__ == '__main__':
    check(analyze()==json.loads((HERE/'repeat_result.json').read_bytes()))
    print('All repeat counts match.')
