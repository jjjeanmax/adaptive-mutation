"""Frozen balanced control. Receiver observations never enter the predictions."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture310b as c
from capture310b import check
from score310 import times
from oracle310b import verify


def is_sum(part):
    return all(r[k]==r[k+1] for r in part for k in range(0,8,2))


def score(row, stats, clocks):
    k = c.Binding(*row['binding'])
    raw = row['evidence']
    parts = tuple(c.Part(k,j,tuple(map(tuple,a))) for j,a in enumerate(row['parts']))
    check(len(parts)==2 and k.recipient==k.task and k.version==row['block']+1==k.session)
    check(row['file']=='record' and row['hash']==sha256(c.FLAT.pack(*raw['original'])).hexdigest())
    v = c.Options(k,(c.SUM,c.DIFF),raw['copy_permit'])
    decision = c.review(k,parts,v,complete=True)
    check(list(decision)==row['prediction'])
    kind, scope = verify(raw)
    admit,issued,queued,start,done = row['times']
    check(0<admit<=issued<=queued<=start<=done<=row['writer']<=row['last_check'])
    check(row['active']==(issued<queued<admit+c.DUE))
    early = admit<issued<queued<min(admit+c.DUE,start)
    cond = row['condition']
    visible = row['visible']
    if visible is None:
        check(row['stored'] is None)
    else:
        check(done<=visible<=row['last_check'] and row['stored']==raw['observed'])
        check(verify(dict(raw,observed=row['stored']))==(kind,scope))
        clocks[cond+'_visible'].append(visible-done)
    for name in ([cond,cond+'/'+kind,cond+'/'+kind+'/'+scope] if cond=='apply' else [cond]):
        t = stats[name]
        t['n'] += 1
        t['right_kind'] += decision.kind==kind
        t['right_scope'] += decision.scope==scope
        t['early_correct_both'] += early and decision[:2]==(kind,scope)
        t['wrong'] += decision.kind not in (kind,'unknown') or decision.scope not in (scope,'unknown')
        t['any_commit'] += visible is not None
        t['visible_in_250'] += visible is not None and 0<visible-done<c.DUE
        t['different_expressions_correct'] += (parts[0].rows!=parts[1].rows)==(kind=='complete')
        t['pair_sign_correct'] += (is_sum(parts[0].rows)!=is_sum(parts[1].rows))==(kind=='complete')
    clocks[cond+'_decision'].append(queued-admit)
    clocks[cond+'_margin'].append(start-queued)
    return kind,scope,raw['copy_permit'],tuple(p.rows for p in parts)


def main():
    data = (HERE/'records310b.json').read_bytes().replace(b'\r\n',b'\n')
    digest = sha256(data).hexdigest()
    check(digest=='0602bbae240e07a2eefc02317d93593d66d4432de7fbdee3eb4d9271fe57aa9f')
    src = json.loads(data)
    for name,pin in src['inputs'].items():
        buf = (HERE/name).read_bytes()
        check(pin in (sha256(buf).hexdigest(),sha256(buf.replace(b'\r\n',b'\n')).hexdigest()))
    check(set(src['inputs'])==set(c.FILES))
    stats,clocks = defaultdict(Counter),defaultdict(list)
    sets = [defaultdict(Counter) for _ in range(2)]
    twins, pairs, blocks = defaultdict(dict),defaultdict(list),defaultdict(set)
    keys = set()
    for r in src['records']:
        kind,scope,permit,parts = score(r, stats, clocks)
        no,b = r['pair'],r['block']
        key = c.Binding(*r['binding'])
        check(key.task not in keys and (key.task-1)//2==no)
        keys.add(key.task)
        check((no//4 if no<128 else no-96)==b)
        blocks[b].add(r['hash'])
        pairs[no].append((kind,permit,r['condition']))
        if no>=128:
            check(not permit)
            continue
        check(r['condition']=='apply')
        twins[b,parts][permit] = (kind,scope)
        for i in range(2):
            sets[i][b,permit,parts[i]][kind]+=1
    check(keys==set(range(1,289)) and set(pairs)==set(range(144)))
    check(len(blocks)==48 and all(len(h)==1 for h in blocks.values()))
    balance = Counter()
    for no,items in pairs.items():
        check(len(items)==2 and items[0][1]==items[1][1])
        if no<128:
            balance['same' if items[0][0]==items[1][0] else 'different']+=1
        else:
            check({v[2] for v in items}=={'cancel','delay'})
    check(len(twins)==128)
    for v in twins.values():
        check(set(v)=={True,False} and v[True][0]==v[False][0])
        balance['scope_changes' if v[True][1]!=v[False][1] else 'scope_stable']+=1
    for i,groups in enumerate(sets):
        check(len(groups)==128 and all(x==Counter(summary=1,complete=1) for x in groups.values()))
        balance['ceiling_part_'+str(i+1)]=sum(max(x.values()) for x in groups.values())
    result = dict(record_pin=digest,counts=stats,control=balance,ns={k:times(v) for k,v in clocks.items()})
    out = HERE/'scores310b.json'
    buf = (json.dumps(result,sort_keys=True,indent=2)+'\n').encode()
    if not out.exists():
        with out.open('xb') as f:
            f.write(buf)
    check(out.read_bytes().replace(b'\r\n',b'\n')==buf)
    print(balance,stats['apply'])


if __name__=='__main__':
    main()
