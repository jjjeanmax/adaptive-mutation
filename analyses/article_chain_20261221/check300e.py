"""Match published task evidence, without assuming that a review refers to final content."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
DEST = HERE/'sample300e.json'


def check(ok):
    if not ok:
        raise ValueError('inconsistent tables')


def compare(top, key):
    if not top:
        return 'absent'
    best = max(top.values())
    tied = [p for p,t in top.items() if t==best]
    return 'tie' if len(tied)>1 else 'right' if tied==[key] else 'wrong'


def study(prs,issues,revs):
    index = {x['id']:x for x in prs}
    check(len(index)==len(prs)==18563)
    related = defaultdict(set)
    earlier, linked, reviews = defaultdict(set),defaultdict(list),defaultdict(list)
    for x in issues:
        p = x['pr_id']
        linked[p].append(x)
        related[x['id']].add(p)
        if max(x['published_at'],x['created_at']) < index[p]['created_at']:
            earlier[x['id']].add(p)
    for r in revs:
        check(r['pr_id'] in index)
        reviews[r['pr_id']].append(r)
    def approved(p,cut):
        p0 = index[p]
        start = max(p0['created_at'],p0['published_at'])
        return [r for r in reviews[p] if r['author'] and p0['author']
                and r['author'].casefold()!=p0['author'].casefold()
                and r['state']=='APPROVED'
                and min(r['submitted_at'],r['published_at'])>start
                and max(r['submitted_at'],r['published_at'])<cut]
    stats,groups = Counter(),defaultdict(Counter)
    accepted,challenge = [],[]
    for p,row in index.items():
        end = row['merged_at']
        if not end:
            continue
        stats['merged'] += 1
        if len(linked[p])!=1 or p not in earlier[linked[p][0]['id']]:
            continue
        stats['single'] += 1
        docs = approved(p,end)
        if docs:
            accepted.append(row)
        pool = {j for j in earlier[linked[p][0]['id']] if index[j]['published_at']<end}
        all_rows = {j for j in related[linked[p][0]['id']] if index[j]['published_at']<end}
        for name,candidates in [('prior',all_rows),('early_prior',pool),
                     ('early_open',{j for j in pool if not index[j]['closed_at'] or index[j]['closed_at']>=end}),
                     ('open',{j for j in all_rows if
                    not index[j]['closed_at'] or index[j]['closed_at']>=end})]:
            check(p in candidates)
            if len(candidates)<2:
                continue
            if name=='open':
                challenge.append(row)
            starts = {j:index[j]['published_at'] for j in candidates}
            approvals = {j:max(max(r['submitted_at'],r['published_at']) for r in rs)
                         for j in candidates if (rs:=approved(j,end))}
            groups[name+'/last_created'][compare(starts,p)] += 1
            groups[name+'/last_approved'][compare(approvals,p)] += 1
            groups[name+'/only_approved'][compare(approvals,p) if len(approvals)<2 else 'many'] += 1
    stats.update(prs=len(prs),reviews=len(revs),links=len(issues),approved=len(accepted),
                 challenge=len(challenge))
    def order(row):
        return row['merged_at'],row['url']
    accepted.sort(key=order)
    selected = {}
    for kind,subset in [('open',sorted(challenge,key=order)),
                       ('systematic',[accepted[i*len(accepted)//12] for i in range(12)])]:
        for row in subset:
            rs = approved(row['id'],row['merged_at'])
            sel = selected.setdefault(row['url'],dict(group=[],head=row['head_ref_oid'],
                  merged=row['merged_at'],approved=sorted(r['submitted_at'] for r in rs)))
            sel['group'].append(kind)
    return dict(counts=stats,groups=groups),selected


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    sys.path.insert(0,str(HERE.parents[1]/'.venv/arena254/deps'))
    import agent_sources300e as src
    result,targets = study(*src.rows())
    result['release'] = src.REVISION
    if len(sys.argv)>1:
        with DEST.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,sort_keys=True,indent=2)
            f.write('\n')
    check(result==json.loads(DEST.read_bytes()))
    print(json.dumps(targets))
