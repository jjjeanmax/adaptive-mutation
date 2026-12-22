"""Link reports after verifying the sealed predictions. Offline only."""
from collections import Counter
import json
import re
from statistics import median

from prefix import HERE, LEADS, PILOT, digest, load, predict, require, stamp


def read(name):
    return [json.loads(x) for x in (HERE/(name+'.jsonl')).read_bytes().splitlines()]


def latest(events):
    if not events:
        return None
    t = max(e[0] for e in events)
    return [e for e in events if e[0]==t]


def compare(pr, report, state):
    require(pr['pr']==report['pr'] and pr['merged']==report['merged'],'identity or merge time')
    lag = stamp(report['created'])-stamp(pr['merged'])
    require(lag>0 and '2026-12-15'<=report['created'][:10]<='2026-12-22','report time')
    require(re.fullmatch('[a-f0-9]{7}',report['merge_sha']),'merge abbreviation')
    prior = [(e['time'],e['state']) for e in pr['reviews'] if stamp(e['time'])<stamp(pr['merged'])]
    last = latest(prior)
    if last and len(last)>1:
        return lag,'tie'
    observed = ('no_review' if report['last']=='NO REVIEW' else report['last'])
    require((observed=='no_review' and report['review'] is report['review_id'] is None)
            or (observed!='no_review' and stamp(report['review'])<stamp(pr['merged']) and
                isinstance(report['review_id'],str) and report['review_id'].isdigit()),'report data')
    return lag,('match' if observed==state and report['review']==(last[0][0] if last else None)
                else 'mismatch')


def version(pr, head, events, report):
    require(re.fullmatch('[a-f0-9]{40}',head),'head')
    require(len(events)==len({e[3] for e in events}),'duplicate review')
    for time,state,sha,rid in events:
        require(stamp(time)>=stamp(pr['created']) and rid.isdigit(),'metadata')
        require(sha is None or re.fullmatch('[a-f0-9]{40}',sha),'revision')
    prior = [e for e in events if stamp(e[0])<stamp(pr['merged'])]
    previous = Counter((e['time'],e['state']) for e in pr['reviews'] if e['time']<pr['merged'])
    if previous!=Counter((e[0],e[1]) for e in prior):
        return 'inconsistent',None
    last = latest(prior)
    if not last:
        return 'none',None
    if len(last)!=1:
        return 'tie',None
    t,state,sha,rid = last[0]
    agree = (rid==report['review_id']) if report else None
    return ('missing' if sha is None else 'same' if sha==head else 'different'),agree


def link(rows,reports,heads,reviewed):
    table = predict(rows)
    require(digest(table)==(HERE/'before.sha256').read_text().strip(),'pre-merge digest')
    cohort = {r['pr']:r for r in rows}
    states = {n:s for n,lead,s,a,b in table if lead==0}
    post = {r['pr']:r for r in reports}
    require(len(post)==len(reports)==38 and {r['issue'] for r in reports}==set(range(372,410))
            and set(post)<=set(cohort) and PILOT<=set(post),'reports')
    outcomes = {n:compare(cohort[n],r,states[n]) for n,r in post.items()}
    snapshot = dict(heads)
    history = {r['pr']:r['reviews'] for r in reviewed}
    first = set(sorted(cohort)[:40])
    require(len(heads)==len(snapshot)==40 and set(snapshot)==first and
            len(history)==len(reviewed) and set(history)<=first,'version selection')
    checks = {n:version(cohort[n],snapshot[n],history[n],post.get(n))
              if n in history else ('unavailable',None) for n in first}
    return table,outcomes,checks


def run():
    return link(load(),read('reports'),json.loads((HERE/'heads.json').read_bytes()),read('reviewed'))


def results(rows, reviewed, parents, differences, effects):
    """Post-hoc comparison of changed file identities after a single-parent merge."""
    snapshot = dict(json.loads((HERE/'heads.json').read_bytes()))
    history = {r['pr']:r['reviews'] for r in reviewed}
    approved = {n for n,l,s,a,b in predict(rows) if l==0 and s=='APPROVED' and n in snapshot}
    require(len(approved)==10,'approval selection')
    merged = {r['pr']:r['merged'] for r in rows}

    def keyed(items, expected):
        require(len(items)==len(expected) and {x['pr'] for x in items}==expected,'subset')
        return {x['pr']:x for x in items}

    observed = keyed(effects,approved)
    stats = {}
    changed = {}
    for n,item in keyed(parents,approved).items():
        require(item['head']==snapshot[n] and item['merged']==merged[n] and
                len(item['parents'])==1,'merge')
        base, = item['parents']
        review, = latest([x for x in history[n] if x[0]<merged[n]])
        require(review[1]=='APPROVED' and review[2],'approval')
        if review[2]!=snapshot[n]:
            changed[n] = review[2]
        a,b = observed[n]['reviewed'],observed[n]['merged']
        require(a['head']==review[2] and b['head']==item['merge'] and b['common']==base,'binding')
        for side in (a,b):
            entries = side['changes']
            require(side['base']==base and side['complete'] is True and
                    0<len(entries)==len({x[0] for x in entries})<300,'change coverage')
            for path,state,old,blob in entries:
                require(re.fullmatch('[a-f0-9]{64}',path) and state in ('added','modified')
                        and old is None and blob and re.fullmatch('[a-f0-9]{40}',blob),'file identity')
        stats[n] = (review[2]==snapshot[n],sorted(a['changes'])==sorted(b['changes']),
                    a['common']==b['common'])
    for n,r in keyed(differences,set(changed)).items():
        require(r['head']==snapshot[n] and r['base']==r['merge_base']==changed[n] and
                r['status']=='ahead' and r['ahead_by']>0 and r['behind_by']==0,'ancestry')
    return stats


def effects():
    return results(load(),read('reviewed'),json.loads((HERE/'parents.json').read_bytes()),
                   json.loads((HERE/'differences.json').read_bytes()),read('effects'))


if __name__=='__main__':
    table,outcomes,checks = run()
    states = {n:s for n,lead,s,a,b in table if lead==0}
    for l in LEADS:
        print(l,'cut ties',sum(stamp(e['time'])==stamp(r['merged'])-l
                                for r in load() for e in r['reviews']))
        for g in (set(states),PILOT,set(outcomes)-PILOT,set(states)-set(outcomes)):
            sample = [(s,a,b) for n,t,s,a,b in table if t==l and n in g]
            print(len(g),Counter(s for s,a,b in sample),sum(a for s,a,b in sample),sum(b for s,a,b in sample))
    lags = [lag for lag,_ in outcomes.values()]
    print('report seconds',min(lags),median(lags),max(lags),Counter(v for lag,v in outcomes.values()))
    print('head',Counter((states[n],v) for n,(v,i) in checks.items()))
    print('reported subset',Counter((v,i) for n,(v,i) in checks.items() if n in outcomes))
    print('other',Counter((v,i) for n,(v,i) in checks.items() if n not in outcomes))
    print('head, files, common base',Counter(effects().values()))
