"""Verify modified graph closure on the same histories. No collection or training on test."""
from collections import Counter, defaultdict, deque
from hashlib import sha256
from pathlib import Path
import sys
import json

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture403 import records, State, digest, require, c
from guard402b import protect
from phase_graph_closure import Closure, stable

ARMS = ('prev','original','closure','both','until_loss','stable','safe_closure')


def projections():
    params = c.fit()
    tree = c.training()[0]
    g = tree.freeze()
    robust = Closure(tree)
    counts = Counter()
    for name,key,lines in records():
        shift = sha256(('403/'+key).encode()).digest()[0]
        all_rows = [[],[]]
        matches = []
        first = defaultdict(deque)
        for side,line in enumerate(lines):
            full = State(params,g)
            loss = State(params,g)
            states = robust.initial
            intact = True
            for i,(path,op,status) in enumerate(line):
                if not side:
                    first[path].append(i)
                elif first[path]:
                    matches.append((first[path].popleft(),i))
                require(full.state in states)
                full_graph = g.predict(full.state,op)[0]
                all_graph,pending = robust.issue(states,op)
                require(full_graph & all_graph == full_graph)
                full.issue(i,op)
                base,current = loss.issue(i,op)
                alt = protect(base,all_graph)
                both = alt if current==alt else base
                values = (base,current,alt,both,both if intact else base,
                          stable(base,current),stable(base,alt))
                require(all(x & base == x for x in values))
                all_rows[side].append(values)
                counts['max_states'] = max(counts['max_states'],len(states))
                counts['observations'] += 1
                counts['uncovered'] += int(g.predict(loss.state,op)[0] & full_graph != full_graph)
                counts['changed'] += int(alt!=current)
                visible = None if (i+shift)%32<4 else status
                intact &= visible is not None
                full.returned(op,status)
                loss.returned(op,visible)
                states = robust.finish(pending,op,visible)
                require(full.state in states)
        yield name,key,all_rows,matches
    yield counts


def evaluate(rows):
    results = defaultdict(lambda:defaultdict(Counter))
    def add(tags,values,target):
        base = values[0]
        for arm,v in zip(ARMS,values,strict=True):
            metrics = dict(n=1,correct=int(v==target),excluded=int(not v&target),
                           gain=int(base!=target and v==target),lost=int(base==target and v!=target),
                           new_ex=int(bool(base&target) and not v&target))
            for tag in tags:
                results[tag][arm].update(metrics)
    for (name,key,work,pairs),(source,lab,lines) in zip(rows,records(True),strict=True):
        require((source,lab)==(name,key))
        for side,(line,forecasts) in enumerate(zip(lines,work,strict=True)):
            for i,(q,values) in enumerate(zip(line,forecasts,strict=True)):
                tags = ['all',name,'q'+str(q),'other' if side else 'routine']
                if i and q!=line[i-1]:
                    tags += ['switch',name+'_switch','to_q'+str(q)]
                add(tags,values,1<<q)
        for i,j in pairs:
            q = lines[1][j]
            tags = ['pairs']+(['diff','pair_q'+str(q)] if q else [])
            for arm,x,y in zip(ARMS,work[0][i],work[1][j],strict=True):
                for tag in tags:
                    results[tag][arm].update(n=1,correct=int(x==1 and y==1<<q),
                                             excluded=int(not x&1 or not y&(1<<q)))
            add(['paired_calls'],work[0][i],1)
            add(['paired_calls'],work[1][j],1<<q)
    original = json.loads((HERE/'results403b.json').read_bytes())
    for tag in ('pairs','diff','paired_calls'):
        r = (original['calls']['loss/all'] if tag=='paired_calls' else
             original['pairs']['loss/all' if tag=='pairs' else 'loss/diff'])
        for arm,acc,excluded in (('prev','prev','prev_ex'),('original','correct','excluded')):
            x = results[tag][arm]
            require((x['n'],x['correct'],x['excluded'])==(r['n'],r[acc],r[excluded]))
    return results


if __name__=='__main__':
    rows=list(projections())
    counts=rows.pop()
    require(len(rows)==276 and counts['observations']==202466)
    signatures=[digest(x) for x in rows]
    detail=dict(summary=dict(checks=counts,forecasts=digest(signatures)))
    if sys.argv[1:]==['--score']:
        require(json.loads((HERE/'seal403c.json').read_bytes())['summary']==detail['summary'])
    else:
        require(not sys.argv[1:])
        c.commit(signatures,detail,'seal403c.json')
    result=evaluate(rows)
    require(signatures==[digest(x) for x in rows])
    c.verify_or_write('results403c.json',dict(**detail,results=result))
    print(result['all']['closure'])
