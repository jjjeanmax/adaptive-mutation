"""251Б. До текущего среза известны только выполненные к нему сообщения."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import groupby
import json
from pathlib import Path
import sys
from typing import NamedTuple

import prepare129 as data
from prepare129 import USE, KINDS, check, granted


HERE = Path(__file__).resolve().parent
PLAN = 'ba302872faa7acef16314fed245998667fe41bf2d7efb3ea53bb45e810cac85d'
FILES = ('InternationalDeclarations', 'PrepaidTravelCost')
HANDLED = 'Payment Handled'
PROFILES = ('none','kind_on_request','kind_on_handling','link_on_request','link_on_handling')
MAIN = 'strict_scoped_link_on_request'
CONTROLS = ('last_any','last_scoped','strict_scoped_none',
            'strict_any_link_on_request','strict_scoped_kind_on_request',
            'strict_scoped_link_on_handling','possible_scoped_link_on_request')


class Notice(NamedTuple):
    at: int
    request: str
    kind: int
    link: str | None


class Decision(NamedTuple):
    key: str | None
    status: str


def free_sets(edges, grants):
    """Возможные и безусловно свободные вершины при всех полных сопоставлениях."""
    owner = {}
    def place(i, seen):
        for g in edges[i]:
            if g in seen:
                continue
            seen.add(g)
            if g not in owner or place(owner[g],seen):
                owner[g] = i
                return True
        return False

    if not all(place(i,set()) for i in range(len(edges))):
        return None
    # Меняем чередующийся путь от свободного согласования до занятого.
    possible = set(grants)-owner.keys()
    while True:
        more = {g for g,i in owner.items() if not edges[i].isdisjoint(possible)}
        if more <= possible:
            break
        possible.update(more)
    # Свободная вершина с инцидентным ребром может быть занята одним обменом.
    return possible, set(grants).difference(*edges)


def latest(approved):
    if not approved:
        return Decision(None,'empty')
    latest_at = max(v[0] for v in approved.values())
    top = [g for g,v in approved.items() if v[0]==latest_at]
    return Decision(top[0],'single') if len(top)==1 else Decision(None,'tie')


def available(grants, requests, messages, profile):
    """Только прошлые секунды. Не выбираем порядок между одновременными записями."""
    if set(t for t,_ in grants.values()).intersection(requests.values()):
        return None
    edges = []
    for req, at in requests.items():
        note = messages.get(req)
        edge = {g for g,(stamp,_) in grants.items() if stamp<at}
        if note is not None and profile.startswith('link_') and note.link is not None:
            edge &= {note.link}
        elif note is not None and profile.startswith('kind_'):
            edge = {g for g in edge if grants[g][1]==note.kind}
        edges.append(edge)
    return free_sets(edges,grants)


def select(free, scope):
    if free is None:
        return Decision(None,'inconsistent')
    possible, certain = free
    options = possible.intersection(scope)
    if not options:
        return Decision(None,'empty')
    if len(options)>1:
        return Decision(None,'multiple')
    key, = options
    return Decision(key,'certain' if key in certain else 'conditional')


def messages(folder, observed):
    """Проекция ранее состоявшихся заявок. События не дают признака будущих заявок."""
    kinds, packets = {}, defaultdict(list)
    for k,name in enumerate(FILES):
        kind = KINDS[k]
        for meta, stream in data.read(folder,name):
            scope = meta['Permit id']
            index = observed.get(scope,{})
            opened = None
            approvals = []
            rejected = False
            last_request = None
            for t,group in groupby(stream,lambda e:e.at):
                rows = list(group)
                for e in rows:
                    if e.activity==USE:
                        check(last_request is None,'несколько запросов одного документа')
                        check(e.ref not in kinds,'повторная запись')
                        if e.ref in index:
                            check(index[e.ref]==e,'не совпадает системная запись')
                            kinds[e.ref] = k
                            link = None
                            if opened is not None and not rejected and len(approvals)==1:
                                a, = approvals
                                if opened<a.at<t and index.get(a.ref)==a:
                                    link = a.ref
                            last_request = Notice(t,e.ref,k,link)
                            packets[scope,'request'].append(last_request)
                    if e.activity==HANDLED and index.get(e.ref)==e and last_request is not None:
                        if last_request.at<t:
                            packets[scope,'handling'].append(last_request._replace(at=t))
                # Группа с запросом и согласованием не раскрывает последнее заранее.
                n = sum(e.activity==kind+' SUBMITTED by EMPLOYEE' for e in rows)
                if n:
                    opened = t if n==1 else None
                    approvals = []
                    rejected = False
                rejected |= any(e.activity.startswith(kind+' REJECTED by ') for e in rows)
                approvals.extend(e for e in rows if granted(e,kind))
    return kinds, packets


def forecast(stream, kinds, request, handling):
    """Ответы для позиции фиксируются до учёта всех фактов её секунды."""
    grants, used = {}, {}
    for at,part in groupby(stream,lambda e:e.at):
        rows = list(part)
        uses = [e for e in rows if e.activity==USE]
        if uses:
            early = {p.request:p for p in request if p.at<at}
            late = {p.request:p for p in handling if p.at<at}
            check(early.keys()<=used.keys() and late.keys()<=used.keys(),'сообщение вне префикса')
            possible = {p:available(grants,used,late if p.endswith('handling') else early,p)
                        for p in PROFILES}
            for e in uses:
                answers = {}
                for space,scope in (('any',grants),
                        ('scoped',{g:v for g,v in grants.items() if v[1]==kinds[e.ref]})):
                    answers['last_'+space] = latest(scope)
                    for key,choices in possible.items():
                        decision = select(choices,scope)
                        tag = space+'_'+key
                        answers['possible_'+tag] = decision
                        answers['strict_'+tag] = (decision if decision.status!='conditional'
                                                  else Decision(None,'conditional'))
                yield e, answers, len(early), len(late)
        for e in rows:
            if e.activity==USE:
                used[e.ref] = at
            for k,kind in enumerate(KINDS):
                if granted(e,kind):
                    grants[e.ref] = at,k


def predict(folder):
    observed = {}
    for meta,stream in data.read(folder,'PermitLog'):
        scope = meta['id']
        index = {e.ref:e for e in stream}
        check(scope not in observed and len(stream)==len(index),'неоднозначный ключ области')
        observed[scope] = index
    kinds, packets = messages(folder,observed)
    sealed = sha256()
    decisions = {}
    for scope,index in observed.items():
        for e,ans,early,late in forecast(index.values(),kinds,packets[scope,'request'],
                                       packets[scope,'handling']):
            check(e.ref not in decisions and e.source=='SYSTEM','дубликат или источник')
            decisions[e.ref] = scope,e,ans,early,late
            sealed.update(json.dumps([e.ref,ans],sort_keys=True).encode()+b'\n')
    check(len(observed)==7065 and len(decisions)==len(kinds)==7541,'объём')
    return decisions,packets,sealed.hexdigest(),observed


def evaluate(folder):
    check(sha256((HERE/'PLAN251B.md').read_bytes()).hexdigest()==PLAN,'план изменён')
    decisions,packets,seal,observed = predict(folder)
    # Независимый код прежнего расчёта открывается только после фиксации прогнозов.
    from score129 import comparisons
    refs,coverage = comparisons(folder,decisions)
    reference = {r:g for r,(g,*_) in refs.items() if g is not None}
    check(len(reference)==7526 and len(set(reference.values()))==len(reference),
          'повтор эталонной записи или смена покрытия')
    messages_audit = defaultdict(Counter)
    for (scope,channel),notes in packets.items():
        for note in notes:
            grant = reference.get(note.request)
            messages_audit[channel].update(n=1,exact=int(note.link is not None),
                wrong=int(note.link is not None and note.link!=grant),
                available_before_later=int(any(e.at>note.at and e.activity==USE
                    for e in observed[scope].values())))
    counts = Counter(scope for scope,*_ in decisions.values())
    simultaneous = Counter((s,e.at) for s,e,*_ in decisions.values())
    stats = defaultdict(lambda:defaultdict(Counter))
    changes = defaultdict(lambda:defaultdict(Counter))
    links = defaultdict(lambda:defaultdict(Counter))
    previous = {g:decisions[r][1].at for r,g in reference.items()}
    review = Counter()
    for r,(scope,e,ans,early,late) in decisions.items():
        target = reference.get(r)
        if target:
            check(target in observed[scope] and observed[scope][target].at<e.at,
                  'ключ за пределами области')
        baseline = ans['last_any'].key
        if target and baseline and baseline!=target:
            other = refs[r][1]
            current = KINDS[0] if other=='claim' else KINDS[1]
            review.update(mismatch=1,spent=int(previous.get(baseline,e.at)<e.at),
                         foreign_kind=int(not granted(observed[scope][baseline],current)))
        partitions = ['all']
        if counts[scope]>1:
            partitions.append('multi')
        if early:
            partitions.append('past')
        if late:
            partitions.append('handled')
        if simultaneous[scope,e.at]>1:
            partitions.append('same_second')
        for category in partitions:
            for k,(g,status) in ans.items():
                c = stats[category][k]
                c['n'] += 1
                c['state_'+status] += 1
                if g is not None:
                    links[category][k][g] += 1
                if target is None:
                    c['no_reference'] += 1
                    c['unverified'] += int(g is not None)
                elif g is None:
                    c['unresolved'] += 1
                else:
                    c['hit' if g==target else 'wrong'] += 1
            if target:
                new = ans[MAIN].key==target
                for rule in CONTROLS:
                    prior = ans[rule].key==target
                    changes[category][rule].update(n=1,prior=int(prior),gain=int(new and not prior),
                        loss=int(prior and not new),both=int(new and prior))
    for category,policies in stats.items():
        for name,c in policies.items():
            c['repeat_excess'] = sum(n-1 for n in links[category][name].values())
            check(c['n']==sum(c[k] for k in ('no_reference','wrong','hit','unresolved')),
                  'итог')
        for rule,c in changes[category].items():
            check(c['both']+c['loss']==c['prior']==policies[rule]['hit'] and
                  c['both']+c['gain']==policies[MAIN]['hit'],'парный итог')
    base = stats['all']['possible_any_none']
    check(base['hit']==6884 and base['wrong']==0 and stats['all']['last_any']['wrong']==248,
          'расхождение с 129')
    return dict(plan=PLAN,source=data.PINS,forecast=seal,coverage=coverage,reference=len(reference),
                distinct=len(set(reference.values())),notices=messages_audit,review=review,
                main=MAIN,stats=stats,paired=changes)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']),'укажите папку и необязательный --write')
    totals = evaluate(Path(sys.argv[1]))
    data.record('score251b.json',totals,len(sys.argv)==3)
    print(totals['forecast'],totals['stats']['all'][MAIN])
