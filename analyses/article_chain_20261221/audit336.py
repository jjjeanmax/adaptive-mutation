"""Independent counts, order and binding checks on the frozen 336 observations."""
from collections import Counter, defaultdict
from itertools import permutations
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture336 as c
from capture336 import check
import azure336


def recount(name,seal,prior):
    dev = name==c.DEV
    counts = Counter()
    facts = Counter()
    with c.duckdb.connect(config={'threads':3,'temp_directory':''}) as db:
        db.execute('SET enable_progress_bar=false')
        calls = c.audit(db,name,True)
        c.bind(db,name,calls)
    own,versions,views,writes,states,publishes = (defaultdict(list) for _ in range(6))
    changes = defaultdict(list)
    history = defaultdict(list)
    for x in calls:
        key = x.day,x.key
        env = x.day,x.args.get('environment')
        if c.card(x):
            versions[key].append(c.card(x))
        if x.op in (c.RUN,c.TAG):
            own[x.owner,x.key].append(x)
        if x.op in (c.GET,c.TAG):
            (views if x.op==c.GET else writes)[key].append(x)
        if x.op in (c.RUN,c.VIEW):
            (states if x.op==c.VIEW else publishes)[env].append(x)
        if x.code==0 and x.op in (c.TAG,c.RUN,'ensure_checkpoint'):
            changes[x.day,x.key or x.args.get('ckpt_id')].append(x)
        if x.op in c.model.FEATURES and not x.tied:
            history[x.owner].append(x)
        if x.op==c.GET:
            facts['reads']+=1
            if x.nt is not None and x.t<x.nt and x.s==x.ns:
                facts['tied_next_simulated']+=1
    idx = own,{k:set(v) for k,v in versions.items()},views,writes,states,publishes
    test = seal['development'] if dev else seal['test'][name]
    if not dev:
        path = c.DEST/(name+'.jsonl')
        check(c.digest(path)==test['forecasts'])
        rows = {r[0]:r[1:] for r in map(json.loads,path.read_bytes().splitlines())}
        check(len(rows)==test['counts']['forecasts'])
    pairs = defaultdict(list)
    truth = Counter()
    split = Counter()
    patterns = Counter()
    for e in c.attempts(calls,counts):
        # Reconstruct the four inputs independently from a chronological slice.
        ops = [a for a in history[e.owner] if a.t<e.t and a.nt is not None and
               a.ns is not None and a.t<a.nt<e.t and a.s<a.ns<e.s]
        last = [1 if a.op==c.RUN else -1 for a in ops if a.op in (c.RUN,c.TAG)]
        o = {a.op for a in ops}
        p = (int('get_deployed' in o),int(bool({'get_deployed','list_deployments'}&o)),
             int(bool({'latest_approved','list_checkpoints'}&o)),last[-1] if last else 0)
        if not dev:
            saved,scores,stable = rows[e.uid]
            check(p==tuple(saved) and scores[1]==p[0] and stable==2)
            check(all(scores[i]==2/3 for i in (0,2,3,4)))
        y = c.classify(e,idx)
        if y=='no_card':
            split['failed' if e.code!=0 else 'unbound' if not e.data else 'incomplete']+=1
        if y in ('action_order','no_later_call'):
            a = next(a for a in own[e.owner,e.key] if a.t>e.t and a.code==0)
            if y=='action_order':
                split['same_tick_read_action' if e.s==a.s and e.batch<a.batch else 'other_order']+=1
            else:
                split['terminal' if a.nt is None else 'next_tied' if a.s==a.ns else 'other_next']+=1
        if type(y) is not int:
            truth[y]+=1
            continue
        truth['deploy' if y else 'approval']+=1
        patterns[str(p)+':'+str(y)]+=1
        a = next(a for a in own[e.owner,e.key] if a.code==0 and a.t>e.t)
        observers = states[a.day,a.args['environment']] if y else views[e.day,e.key]
        w = next(w for w in observers if w.t>a.nt and w.s>a.ns and w.data and
                 w.task!=e.task and w.user!=e.user)
        check(a.s>e.s and a.t>e.t and a.batch>e.batch and w is not a)
        if y:
            check(c.deployment(w)==c.deployment(a) and w.data['deployed_by']==e.user)
        else:
            check(c.card(w)==c.card(a)==c.card(e) and set(w.data['approvers'])==
                  set(a.data['approvers'])==set(e.data['approvers'])|{e.user})
        hazards = []
        if not y and a.args.get('sender')!=e.user:
            hazards.append('sender')
        if any(z.op=='ensure_checkpoint' and not(c.after(z,e) or c.after(w,z))
               for z in changes[e.day,e.key]):
            hazards.append('ensure')
        if any(z.op==c.TAG and not z.key and not(c.after(z,e) or c.after(w,z))
               for z in changes[e.day,e.key]):
            hazards.append('short_tag')
        if p[0] and not any(z.op==c.VIEW and z.batch is not None and z.batch<e.batch
                            for z in ops):
            hazards.append('unbound_prior_view')
        if not hazards:
            facts['retained']+=1
        for hazard in hazards:
            facts[hazard]+=1
        pairs[e.day,c.encoded(e.args),c.encoded(e.data)].append((e.t,y,e.user,p[0],not hazards))
    check(counts==test['counts'] and truth==(test['outcomes'] if dev else prior[name]['observations']))
    for group in pairs.values():
        parts = [[x for x in sorted(group) if x[1]==target] for target in (0,1)]
        for a,b in zip(*parts):
            facts['pairs']+=1
            facts['different_reader']+=a[2]!=b[2]
            facts['direct']+=a[3]==0 and b[3]==1
            facts['clean_pair']+=a[4] and b[4]
    if not dev:
        check(facts['pairs']==prior[name]['pairs']['n'])
        check(facts['direct']==prior[name]['pairs']['methods']['direct'].get('both',0))
    return dict(counts=facts,order=split,features=patterns)


def main():
    seal = json.loads(c.SEAL.read_bytes())
    check(c.pins()==seal['code'])
    prior = json.loads((HERE/'results336.json').read_bytes())
    report = {}
    for name in (c.DEV,*c.EVAL):
        report[name] = recount(name,seal,prior)
        print(name,report[name]['counts'],report[name]['order'],flush=True)
    data = json.loads((HERE/'azure336.json').read_bytes())
    for rows in permutations(data['rows']):
        check(azure336.replay(rows)==data['result'])
    path = HERE/'audit336.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(report,indent=2,sort_keys=True)+'\n')
    check(report==json.loads(path.read_bytes()))


if __name__=='__main__':
    main()
