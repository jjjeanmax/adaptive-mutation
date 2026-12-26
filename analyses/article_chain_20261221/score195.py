"""Join precommitted directions to the reference, with an explicit order sensitivity."""
from bisect import bisect_right
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path
import sys

import predict195 as p
from predict195 import c, check, digest, HERE, RULES, save
from score138 import reference, matching, LIMIT, UNIT
import reference_order146 as order
import order179
from score194 import count

SEAL = '0c5134a561ead04504916c97abe370bb8f002ff426178d0bf218a6f8f6a1c9f6'
GATE = LIMIT*UNIT


def clock(x):
    # More decimal places occur in the initial stamp of early archives.
    return Decimal(str(x)) * 10**21


def facts(rec, part):
    if part == 'r08b':
        refs = reference(rec)
        tags = order.ordering(rec)
        rows = [(x[2]=='agent', x[0], x[3], tag=='before')
                for x,tag in zip(refs,tags,strict=True)]
        return rows, list(matching(refs,False)), 0
    data = p.archives.p
    gold = data.targets(rec)
    rows = []
    skipped = 0
    for at,i,_ in data.events(rec):
        if i not in gold:
            continue
        actor,q = gold[i]
        if actor is None:
            skipped += 1
        else:
            rows.append((bool(actor),clock(at),q if actor else 0,False))
    return rows, [], skipped


class Timeline:
    """Phase timestamps are (time,0). A tied observation is after by default."""
    def __init__(self, rec, rows, groups, ordered):
        finish = clock(rec['observation_end_s'])
        timeline = [(clock(t['time_s']), t['state']) for t in rec['truth']]
        self.initial = timeline[0][1]
        check(self.initial == 0 and all(t<u and q!=w
              for (t,q),(u,w) in zip(timeline,timeline[1:])))
        self.events = [(t,0) for t,_ in timeline[1:] if t<finish]
        self.phases = [q for t,q in timeline if t<finish]
        self.total = len(self.events)
        self.episodes = [(clock(x['started_s']),clock(x['ended_s'])) for x in rec['episodes']]
        self.owner = [None]
        for at,_ in self.events:
            episode, = [e for e in self.episodes if e[0]<=at<=e[1]]
            self.owner.append(episode)
        self.targets, self.group = [], {}
        self.overlap = set()
        self.registrations = Counter()
        for tick, items in groups:
            for j,_,_ in items:
                actor, at, primary, before = rows[j]
                check(j == len(self.targets))
                check(primary == (self.phases[bisect_right(self.events,(at,1))] if actor else 0))
                x = (at, -1 if ordered and before else 1)
                k = actor and bisect_right(self.events,x)
                q = self.phases[k]
                self.targets.append((actor,x,k,q))
                if actor and k and at<=self.owner[k][1] and x>self.events[k-1]:
                    self.registrations[k]+=1
                key = actor,tick
                if key in self.group and self.group[key]!=x:
                    self.overlap.add(key)
                self.group[key] = x
        check(len(rows)==len(self.targets))

    def assign(self, index, s):
        actor, now, k, q = self.targets[index]
        if not actor:
            return 'routine', None
        if not k:
            return 'no_change', None
        if any((actor,t) in self.overlap for t in (s.start,s.left,s.right)):
            return 'mixed_order', None
        start, left, right = (self.group[actor,t] for t in (s.start,s.left,s.right))
        check(start<=left<right<=now)
        at = self.events[k-1]
        a,b = self.owner[k]
        if start[0]<a or now[0]>b:
            return 'other_episode', None
        if not start<at:
            return 'no_change', None
        if k>1 and start<self.events[k-2]:
            return 'multiple', None
        if s.old != 1 << self.phases[k-1] or s.new != 1 << q:
            return 'direction', None
        if not left<at<=right:
            return 'boundary', None
        age = now[0]-at[0]
        check(age>=0)
        return 'tie' if not age else ('late' if age>=GATE else 'prompt'), k


def signal_counts(timeline, answers, groups):
    results = {}
    seen = [set() for _ in RULES]
    early = [set() for _ in RULES]
    stats = [Counter() for _ in RULES]
    by_phase = [Counter() for _ in RULES]
    base = Counter()
    for k,q in enumerate(timeline.phases[1:],1):
        base[f'q{q}']+=1
        base['changes']+=1
        if not timeline.registrations[k]:
            base['empty']+=1
    for tick,batch in groups:
        emitted = set()
        for i,item,_ in batch:
            for j,s in enumerate(answers[i].signals):
                if s is None:
                    continue
                cell = stats[j]
                if not s.fresh:
                    cell['suppressed']+=1
                    continue
                key = (item.query.before,j,s)
                if key in emitted:
                    cell['simultaneous']+=1
                    continue
                emitted.add(key)
                cell['alerts']+=1
                reason,k = timeline.assign(i,s)
                cell[reason]+=1
                if k is None:
                    cell['invalid']+=1
                    continue
                if k in seen[j]:
                    cell['duplicates']+=1
                else:
                    seen[j].add(k)
                if reason=='prompt':
                    early[j].add(k)
    for j,key in enumerate(RULES):
        for k in early[j]:
            by_phase[j][f'prompt_q{timeline.phases[k]}']+=1
        cell = stats[j]
        cell['recognized'] = len(seen[j])
        cell['registered'] = len(early[j])
        check(cell['alerts']==cell['invalid']+cell['recognized']+cell['duplicates'])
        check(cell['registered']<=cell['recognized']<=timeline.total)
        cell.update(by_phase[j])
        results[key]=cell
    return base, results


def states(timeline, answers, pairs):
    rows = defaultdict(Counter)
    matches = Counter()
    for i,out in enumerate(answers):
        q = timeline.targets[i][3]
        bit = 1 << q
        before,after = out.raw,out.phases
        check(after & before == after and after)
        detail = count(after,bit)
        detail.update(old_correct=int(before==bit), old_excluded=int(not before&bit),
                      new_exclusion=int(bool(before&bit) and not after&bit),
                      changed=int(before!=after), conflict=int(out.conflict))
        for key in ('all',f'q{q}'):
            rows[key].update(detail)
    for _,a,b in pairs:
        right = 1 << timeline.targets[b][3]
        was = answers[a].raw==1 and answers[b].raw==right
        is_now = answers[a].phases==1 and answers[b].phases==right
        matches.update(n=1, old=int(was), correct=int(is_now), lost=int(was and not is_now))
    return rows,matches


def gates(stats,rows,matched):
    now = stats['tolerant']
    gates = {k:now['registered']>stats[k]['registered'] and now['invalid']<=stats[k]['invalid']
             for k in ('twice','adjacent')}
    all_rows = rows['all']
    gates['refine'] = (all_rows['correct']>all_rows['old_correct'] and
                       not all_rows['new_exclusion'] and not matched['lost'] and
                       all(x['n']>0 and 5*x['correct']>=4*x['n'] and 20*x['excluded']<=x['n']
                           for x in (rows[f'q{i}'] for i in range(6))))
    return gates


def verify(total, rows, earlier, modes):
    part,mode,name,view = total.split('/')
    if view!='primary':
        return
    for key,cell in rows.items():
        check(cell['correct']+cell['wrong']+cell['uncertain']==cell['n'])
        if part=='r08b':
            old = modes['scores'][mode+'/'+name][key]
            check((cell['n'],cell['old_correct'],cell['old_excluded']) ==
                  (old['n'],old['correct'],old['excluded']))
        else:
            old = earlier['by_phase'][part+'/'+mode+'/explicit'][key]
            check((cell['n'],cell['old_correct'],cell['old_excluded']) ==
                  (old['total'],old['right'],old['excluded']))


def report(folder, root):
    check(digest(HERE/'sealed195.json')==SEAL)
    doc = c.read('sealed195')
    check(doc['pins']==p.pins() and tuple(doc['rules'])==RULES and doc['width']==p.WIDTH)
    for name in ('reference_order146.py','score138.py'):
        check(digest(HERE/name)==order179.PINS[name])
    order.provenance(root)
    earlier, modes = c.read('score184c'),c.read('score194b')
    scores, alerts = [defaultdict(lambda:defaultdict(Counter)) for _ in range(2)]
    origins, matches, runs = defaultdict(Counter),defaultdict(Counter),defaultdict(list)
    last = None
    for part,i,mode,name,groups,values,rec in p.samples(folder,root):
        answers = p.replay(groups,values)
        check(p.seal(groups,answers) == doc['seals'].pop(f'{part}/{mode}/{name}/{i}'))
        if (part,i)!=last:
            last = (part,i)
            source,pairs,unbound = facts(rec,part)
            views = {'primary':Timeline(rec,source,groups,False)}
            if part=='r08b':
                views['ordered'] = Timeline(rec,source,groups,True)
        for view,timeline in views.items():
            total = f'{part}/{mode}/{name}/{view}'
            changes,alerts_run = signal_counts(timeline,answers,groups)
            origins[total].update(changes)
            origins[total].update(unbound=unbound)
            current,paired = states(timeline,answers,pairs)
            matches[total].update(paired)
            for k,cell in current.items():
                scores[total][k].update(cell)
            for k,cell in alerts_run.items():
                alerts[total][k].update(cell)
            runs[total].append([changes['changes'],current['all']['n'],
                current['all']['correct'],current['all']['excluded'],
                *[a[k] for a in alerts_run.values() for k in ('registered','invalid')]])
    check(not doc['seals'] and len(scores)==20)
    decisions = {}
    for key, rows in scores.items():
        verify(key,rows,earlier,modes)
        part = key.split('/')[0]
        check(origins[key]['changes']==dict(r08b=108,test=430,r06=2594)[part])
        check(origins[key]['unbound']==earlier['unbound'].get(part,0))
        decisions[key] = gates(alerts[key], rows, matches[key])
    return dict(seal=SEAL, rules=RULES, origins=origins, scores=scores, alerts=alerts,
                pairs=matches, criteria=decisions, runs=runs,
                run_fields=['changes','n','correct','excluded']+
                    [f'{k}_{s}' for k in RULES for s in ('registered','invalid')],
                timing=None, corporate_validation=None)


if __name__ == '__main__':
    save('score195',report(*map(Path,sys.argv[1:3])),sys.argv[3:])
