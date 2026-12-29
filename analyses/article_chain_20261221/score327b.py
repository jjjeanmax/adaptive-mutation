"""Deferred outcome validation of independently observed issue comments."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from capture327b import (load, attempts, pins, digest, hashed, check, path_for, HERE,
                         MOLE, RULES, SEAL, GET, ADD, CHANGES, revision, valid, available)


def message(call):
    if not call.data or not call.client:
        return None
    d = call.data
    if (call.args.get('sender') != call.who or d.get('username') != call.who
            or d.get('user') != call.who or not d.get('id')):
        return None
    def content(mapping):
        return {mapping[k] for k in ('body','text','comment') if valid(mapping.get(k))}
    fields = content(d)
    if len(fields) != 1 or fields != content(call.args) or fields != content(call.client):
        return None
    return hashed(d)


def comments(view):
    items = view.data.get('comments') if view.data else None
    if (type(items) is not list or any(type(x) is not dict or not x.get('id')
            or x.get('issue_id') != view.key[2] for x in items)
            or len({hashed(x['id']) for x in items}) != len(items)):
        return None
    return items


def classify(view, log):
    previous = comments(view)
    if previous is None:
        return 'unbound_view'
    rev = revision(view.data)
    post = None
    failure = 'no_witness'
    for e in log:
        if e.t < view.t or e.code != 0:
            continue
        if e.op in CHANGES:
            return 'changed_before_witness' if post else 'changed_before_post'
        if e.op == ADD and post is None:
            if e.tied or e.t <= view.t or e.ts <= view.ts:
                return 'ambiguous_post'
            if any(other.op == ADD and other is not e and other.code == 0
                   and other.t >= view.t and (other.t == e.t or other.ts < e.ts)
                   for other in log):
                return 'ambiguous_post'
            fingerprint = message(e)
            if not fingerprint:
                return 'unbound_post'
            if any(x['id'] == e.data['id'] for x in previous):
                return 'old_post'
            if e.who == view.who:
                if e.task != view.task or e.batch <= view.batch:
                    return 'other_session_or_same_batch'
            elif e.task == view.task:
                return 'shared_session'
            post = e
        if (not post or e.op != GET or e.who in (view.who,post.who)
                or e.task in (view.task,post.task) or not available(post,e)):
            continue
        items = comments(e)
        if items is None:
            continue
        if revision(e.data) != rev:
            return 'revision_changed'
        observed = {hashed(m) for m in items}
        if not {hashed(m) for m in previous} <= observed:
            failure = 'previous_not_preserved'
            continue
        if fingerprint not in observed:
            failure = 'post_not_seen'
            continue
        return (int(view.who == post.who),hashed((post.key,post.task,post.t,fingerprint)))
    return failure if post else 'no_post'


def summary(rows):
    by_rule = {}
    for c,rule in enumerate(RULES):
        mat = Counter((truth,bits[c]) for _,_,truth,bits,_,_ in rows)
        tn,fp,fn,tp = (mat[pair] for pair in ((0,0),(0,1),(1,0),(1,1)))
        by_rule[rule] = dict(tn=tn,fp=fp,fn=fn,tp=tp,correct=tn+tp)
    return dict(n=len(rows),results=by_rule)


def pairs(rows):
    groups = defaultdict(lambda: [[],[]])
    for row in rows:
        groups[row[1]][row[2]].append(row)
    paired = [(p,q) for neg,pos in groups.values()
              for p,q in zip(sorted(pos,key=lambda r:r[0]), sorted(neg,key=lambda r:r[0]))]
    same = [(p,q) for p,q in paired if p[4] and p[4] == q[4] and p[5] == q[5] == 'match']
    addressed = [(p,q) for p,q in same if p[3][1] != q[3][1]]
    def tab(data):
        return dict(n=len(data),both_right={
            rule:sum(p[3][c] and not q[3][c] for p,q in data) for c,rule in enumerate(RULES)},
            same_features=sum(p[3] == q[3] for p,q in data))
    return dict(all=tab(paired),same_mandate=tab(same),one_recipient=tab(addressed))


def main(root):
    seal = json.loads(SEAL.read_bytes())
    p = path_for(root)
    check(seal['pins'] == pins() and digest(p) == seal['predictions']
          and seal['manifest'] == digest(MOLE / 'upstream_manifest.json')
          and seal['rules'] == list(RULES))
    frozen = {uid:(bits,tag,mandate) for uid,bits,tag,mandate in
              map(json.loads,p.read_bytes().splitlines())}
    check(len(frozen) == seal['counts']['forecasts'])
    calls,by = load(root,score=True)
    stats,counts,linkage,by_status = Counter(),Counter(),Counter(),defaultdict(Counter)
    rows,unique,distinct,answers = [],set(),set(),set()
    for uid,e in attempts(calls,stats):
        bits,tag,mandate = frozen.pop(uid)
        status = ('absent' if not tag else 'unknown' if not e.data else
                  'match' if tag == revision(e.data) else 'different')
        linkage[status] += 1
        check(not bits[1] or tag)
        outcome = classify(e,by[e.key])
        label = str(outcome[0]) if type(outcome) is tuple else outcome
        counts[label] += 1
        by_status[status][label] += 1
        if bits[1]:
            by_status['addressed'][label] += 1
        if type(outcome) is not tuple:
            continue
        truth,answer = outcome
        rows.append(((e.t,e.ts,uid),hashed((answer,e.args,e.data)),truth,bits,mandate,status))
        unique.add(e.key)
        distinct.add(revision(e.data))
        answers.add(answer)
    check(not frozen and dict(stats) == seal['counts'] and sum(counts.values()) == stats['forecasts'])
    result = dict(attempts=stats,outcomes=counts,linkage=linkage,by_status=by_status,
                  objects_by_day=len(unique),revisions=len(distinct),posts=len(answers),
                  total=summary(rows),same_version=summary([r for r in rows if r[5]=='match']),
                  pairs=pairs(rows))
    out = HERE / 'scores327b.json'
    if out.exists():
        check(json.loads(out.read_bytes()) == result)
    else:
        with out.open('x',encoding='utf8',newline='\n') as stream:
            print(json.dumps(result,indent=2,sort_keys=True),file=stream)
    print(dict(stats),dict(counts),result['pairs'])


if __name__ == '__main__':
    main(Path(sys.argv[1]))
