"""Frozen archive audit of first observed session calls, with explicit controls."""
from collections import Counter, defaultdict, deque
from hashlib import sha256
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture403 import records, require, digest, a, alternatives
from calibration369 import Stream, fit, verify_or_write
from channel368 import commit
from phase_observed_opening405 import Opening, Estimates

ARMS = (*Estimates._fields, 'prev')


def project():
    params = fit()
    signature = digest([sorted((repr(k),v) for k,v in t.items()) for t in params[1]])
    require(signature == json.loads((HERE/'seal369.json').read_bytes())['tables'])
    for name,key,lines in records():
        shift = sha256(('403/'+key).encode()).digest()[0]
        work = [[],[]]
        matches = []
        first = defaultdict(deque)
        for side,line in enumerate(lines):
            cursors = [Stream(*params),Stream(*params)]
            windows = [Opening(),Opening()]
            previous = [None,None]
            for i,(path,op,status) in enumerate(line):
                if not side:
                    first[path].append(i)
                elif first[path]:
                    matches.append((first[path].popleft(),i))
                options = []
                for k, (cursor, obs) in enumerate(zip(cursors,windows,strict=True)):
                    base = cursor.issue(i,*a.request(op))
                    arm = obs.observe(i,op,base)
                    prev = alternatives(base,op,previous[k])[-1]
                    options.append((*arm,prev))
                    require(op!='O' or prev==base)
                work[side].append((op, *options))
                for k,cursor in enumerate(cursors):
                    seen = None if k and (i+shift)%32<4 else status
                    cursor.finish(seen)
                    previous[k] = (op,seen)
        yield name,key,work,matches


def evaluate(rows):
    results = {}
    for col, mode in enumerate(('full','loss'),1):
        totals = defaultdict(lambda:defaultdict(Counter))

        def add(tags,values,target,second=None):
            def metric(j):
                one = values[j]
                two = 1 if second is None else second[j]
                return one == target and two == 1, not (one & target and two & 1)

            right, wrong = metric(0)
            for j,arm in enumerate(ARMS):
                ok,bad=metric(j)
                tally = dict(n=1, correct=int(ok), excluded=int(bad),
                             gain=int(ok and not right), lost=int(right and not ok),
                             new_ex=int(bad and not wrong), fixed=int(wrong and not bad))
                for tag in tags:
                    totals[tag][arm].update(tally)

        for (name,key,work,pairs),(source,lab,lines) in zip(rows,records(True),strict=True):
            require((source,lab)==(name,key))
            for side,(line,forecasts) in enumerate(zip(lines,work,strict=True)):
                for i,(q,options) in enumerate(zip(line,forecasts,strict=True)):
                    op, v = options[0],options[col]
                    tags = ['all',name,'q'+str(q),'other' if side else 'routine']
                    if i and q!=line[i-1]:
                        tags += ['switch', name+'_switch', 'to_q'+str(q)]
                    if op == 'O':
                        tags += ['opening', 'opening_q'+str(q), name+'_opening',
                                 'other_opening' if side else 'routine_opening']
                        # Witness is recomputed by direct scan of previously stored operations.
                        n = i-1
                        while n>=0 and forecasts[n][0]=='O':
                            n -= 1
                        adjacent = n>=0 and forecasts[n][0]=='G'
                        count = 0
                        while n>=0 and forecasts[n][0] in ('D','C','X','G'):
                            count += forecasts[n][0]!='G'
                            n -= 1
                        witness = adjacent and count>=2
                        require(v[3]==(4 if witness else v[0]) and v[6]==(4 if adjacent else v[0]))
                        require(v[2]==(v[0]|4 if witness else v[0]))
                        require(v[4]==(v[0]|5 if witness else v[0]))
                        if witness:
                            tags += ['witness','witness_q'+str(q)]
                            add(['routine_twin'],v,1)
                    add(tags,v,1<<q)
            for i,j in pairs:
                q = lines[1][j]
                require(lines[0][i]==0 and work[0][i][0]==work[1][j][0])
                tags = ['pairs']
                if q:
                    tags += ['diff','pair_q'+str(q)]
                    if work[0][i][0]=='O':
                        tags.append('opening_diff')
                add(tags,work[1][j][col],1<<q,work[0][i][col])
        results[mode]=totals
    reference = json.loads((HERE/'results403c.json').read_bytes())['results']
    for tag in ('all','routine','other','switch','to_q2','pairs','diff'):
        for field in ('n','correct','excluded'):
            require(results['loss'][tag]['prev'][field]==reference[tag]['prev'][field])
    return results


def main():
    rows=list(project())
    n=sum(len(line) for _,_,work,_ in rows for line in work)
    require(len(rows)==276 and n==202466)
    signatures=[digest(x) for x in rows]
    detail=dict(summary=dict(calls=n,records=len(rows),forecasts=digest(signatures)))
    if sys.argv[1:]==['--score']:
        seal=json.loads((HERE/'seal405b.json').read_bytes())
        require(seal['summary']==detail['summary'] and seal['observations']==digest(signatures))
    else:
        require(not sys.argv[1:])
        commit(signatures,detail,'seal405b.json')
    result=evaluate(rows)
    require(signatures==[digest(x) for x in rows])
    verify_or_write('results405b.json',dict(**detail,results=result))
    print(result['loss']['to_q2']['witnessed'])


if __name__=='__main__':
    main()
