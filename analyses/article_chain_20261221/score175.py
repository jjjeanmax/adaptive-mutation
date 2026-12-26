"""Paired operator and provisional admission times with unchanged predictions."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from random import Random
import sys

import capture175 as run
from capture175 import a, c, check, HERE, read, save, digest, OBSERVERS, NAMES
from score138 import reference, matching
from score167t import summary
from score168t import topic
from score174 import compare
from receipt173 import LIMIT, outcomes, add
from window174 import bounds

TIME = '684cac1a539f0866b8efe58a1c9bf5ed173965ccec2a2ff0431c7079e2cc7922'
PAIRS = ((1,4),(1,5),(4,5))


def validate_early(early,arm,masks):
    checked,copied,values = early
    head,rows = arm
    issued,decoded,published,_,_,_,_,ready = head
    check(all(type(t) is int and t%100==0 for t in (checked,copied)))
    check(decoded<=checked<=copied<=rows[0][0])
    check(all(type(v) is int and 0<=v<=63 for v in values))
    check(len(masks)==len(values)==len(rows))
    if any(values):
        check(tuple(values)==tuple(masks) and issued<=ready<=checked and copied<LIMIT)
        for mask,row in zip(values,rows,strict=True):
            check((row[11] and mask==row[10]) or (not row[11] and row[2]>=LIMIT))
    else:
        check(checked<=published or copied>=LIMIT)


def early_metrics(out,snapshot,j,row,first,q,primary):
    checked,copied,values = snapshot
    delivered = values[j]>0
    before = delivered and copied<row[1]
    timely = before and copied<min(first,LIMIT)
    correct = timely and values[j]==1<<q
    if correct and not primary:
        reason = ('same_time' if row[1]==row[2] else 'control' if row[2]>=first
                  else 'not_received' if not row[11] else 'row_or_limit')
        out['late_'+reason] += 1
    out.update(strict_copy=int(correct and checked<copied),
               strict_confirmed=int(correct and checked<copied and primary))
    out['n'] += 1
    out[f'state_{int(delivered)}{row[11]}'] += 1
    out.update(early=int(delivered),before=int(before),timely=int(timely),
               correct=int(correct),confirmed=int(correct and primary),
               copy_tie=int(delivered and checked==copied),
               start_tie=int(delivered and copied==row[1]))


def changes(out,tag,scope,rows):
    for i,k in PAIRS:
        cell = out[f'{tag}/{NAMES[i]}-{NAMES[k]}/{scope}']
        compare(cell,rows[i][1],rows[k][1])


def criteria(scores,joint,gaps):
    result = {}
    for case in c.MODES:
        for size in a.SIZES:
            key = f'{case}/{size}/'
            for i in OBSERVERS:
                name = key+NAMES[i]
                rows = [scores[name+f'/q{q}'] for q in range(6)]
                check(sum(t['n'] for t in rows)==6088)
                passed = [5*t['primary']>=4*t['n'] and 20*t['issue_excluded']<=t['n']
                          for t in rows]
                result[name] = dict(by_phase=passed,absolute=all(passed))
            for i,k in PAIRS:
                left,right = key+NAMES[i],key+NAMES[k]
                delta = [scores[right+f'/q{q}']['primary']-scores[left+f'/q{q}']['primary']
                         for q in range(6)]
                pairs = joint[right+'/all']['primary']-joint[left+'/all']['primary']
                result[right]['vs_'+NAMES[i]] = dict(delta=delta,pairs=pairs,
                    relative=sum(delta)>0 and min(delta)>=0 and pairs>=0
                             and gaps[right]['overrun']==0)
    return result


def report(root):
    check(digest(HERE/'times175.json')==TIME)
    a.c.p.p.provenance(root)
    data,forecasts = read('times175'),run.forecasts()
    check(data['seed']==run.SEED and data['pins']==run.pins() and
          data['forecasts']==run.PIN and data['dll']==run.LIBRARY and
          data['sqlite']==a.SOURCES and tuple(data['names'])==NAMES)
    rng = Random(run.SEED)
    scores,joint,own,delta,gaps,rooms,pre,per_run = (defaultdict(Counter) for _ in range(8))
    ns = defaultdict(list)
    count = 0
    for i,rec in enumerate(c.model.b.m.source(root)):
        groups = c.c.r.batches(c.model.b.m.incoming(rec))
        refs = reference(rec)
        pairs = list(matching(refs,False))
        for mode in c.MODES:
            lost,*trace = forecasts['entries'][f'r08b/{i}'][1][mode]
            check(sum(c.c.r.losses(len(refs),mode,i))==lost)
            masks = c.recover(trace,3)[0]
            check(len(refs)==len(masks))
            for size in a.SIZES:
                tag = f'{mode}/{size}'
                key = tag+'/'+str(i)
                check(data['issued_hash'].pop(key)==[sha256(bytes(masks)).hexdigest()]*3)
                tape = a.c.p.p.unpack(data['batches'].pop(key))
                results = []
                for step,((tick,items),(order,arms,back,early)) in enumerate(zip(groups,tape,strict=True)):
                    expected_order = list(range(7))
                    rng.shuffle(expected_order)
                    check(order==expected_order and len(arms)==7 and len(back)==3)
                    count += len(arms)*len(items)
                    expected = tuple(masks[j] for j,_,_ in items)
                    for raw in run.CONTROLS:
                        a.validate(arms[raw],0,(63,)*len(items))
                    for pos,h in enumerate(OBSERVERS):
                        a.validate(arms[h],2,expected,back[pos])
                        alias = tag+'/'+NAMES[h]
                        issued,decoded,published,_,arrived,_,closed,ready = arms[h][0]
                        for name,t in dict(issued=issued,decoded=decoded,decode=decoded-arrived,
                                           ready=ready,cycle=closed,compute=issued-back[pos],
                                           publication=published-issued).items():
                            check(t>=0)
                            ns[alias+'/'+name].append(t)
                        if step+1<len(groups):
                            gaps[alias].update(n=1,overrun=int(closed>groups[step+1][0]-tick))
                    validate_early(early,arms[5],expected)
                    for j,(index,_,_) in enumerate(items):
                        check(len(results)==index)
                        q = refs[index][3]
                        use = [arm[1][j][7] for arm in arms]
                        for h in run.CONTROLS:
                            ns[tag+'/'+NAMES[h]+'/use'].append(use[h])
                        for l,r in ((0,2),(3,6),(4,5)):
                            ns[tag+'/'+NAMES[r]+'-minus-'+NAMES[l]].append(use[r]-use[l])
                        flags = {}
                        for h in OBSERVERS:
                            alias = tag+'/'+NAMES[h]
                            head,rows = arms[h]
                            row = rows[j]
                            raw,repeat,other = (0,2,3) if h==1 else (3,6,0)
                            bits = outcomes(row,q,use[raw],use[repeat])
                            flags[h] = bits
                            crossed = outcomes(row,q,use[other],use[repeat])[1]
                            for scope in ('all',f'q{q}'):
                                name = alias+'/'+scope
                                cell = scores[name]
                                check(tuple(topic(cell,row,q,arms[raw][1][j],arms[repeat][1][j],
                                                  masks[index],head,2))==bits[1:4])
                                cell.update(cross=int(crossed))
                                add(own[name],bits)
                                if h==5:
                                    early_metrics(pre[tag+'/'+scope],early,j,row,use[raw],q,bits[1])
                            per_run[alias+'/'+str(i)].update(n=1,primary=int(bits[1]))
                            room = bounds(row,use[raw],use[repeat])
                            rooms[alias].update(room)
                            if room['primary_possible'] and masks[index]==1<<q:
                                rooms[alias].update(right_possible=1,right_present=row[11])
                            for what,t in dict(begin=row[0],entry=row[1],sample=row[2],use=row[7],
                                    use_diff=use[h]-use[raw],entry_diff=row[1]-use[raw]).items():
                                ns[alias+'/'+what].append(t)
                        changes(delta,tag,'all',flags)
                        changes(delta,tag,f'q{q}',flags)
                        results.append(flags)
                check(len(results)==len(refs))
                for q,left,right in pairs:
                    pair = {}
                    for h in OBSERVERS:
                        pair[h] = tuple(x and y for x,y in
                            zip(results[left][h],results[right][h],strict=True))
                        for group in ('all',f'q{q}'):
                            add(joint[tag+'/'+NAMES[h]+'/'+group],pair[h])
                    changes(delta,tag,'pairs',pair)
    check(count==255696 and not data['batches'] and not data['issued_hash'])
    check(all(len(t) in (5120,6088) for t in ns.values()))
    for key,room in rooms.items():
        check(room['n']==6088 and gaps[key]['n']==5108 and joint[key+'/all']['n']==328)
        check(scores[key+'/all']['primary']<=room['right_present']<=room['right_possible'])
    for key,cell in scores.items():
        mode,size,_,scope = key.split('/')
        ref = scores[f'{mode}/{size}/python/{scope}']
        for field in ('issue_right','issue_excluded','n'):
            check(ref[field]==cell[field])
        check(cell['primary']==own[key]['primary'])
    return dict(time=TIME,n=count,scores=scores,joint=joint,own=own,delta=delta,
                gaps=gaps,rooms=rooms,early=pre,per_run=per_run,
                ns={k:summary(v) for k,v in ns.items()},corporate_validation=None,
                criteria=criteria(scores,joint,gaps))


if __name__=='__main__':
    save('score175',report(Path(sys.argv[1])),sys.argv[2:])
