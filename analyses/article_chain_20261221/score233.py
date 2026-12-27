"""Audit only. Read phase references after the worker logs are sealed."""
from base64 import b64decode
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
import json
import sys
import zlib

import live233 as z
from live233 import HERE, a, check, t, f, verify_or_write
from score223 import percentile2
from score135 import UNIT
from score230 import evidence
from phase_request_task_intake import TaskModel
from phase_request_handler_history import handler, COUNT, FORWARD
from phase_request_two_lines import GAP, METHOD, DEPTH
from phase_request_relative_span import extend, update

LOCK = 'b0d9e5d3d22d5df0923c3ebd2f466608f449aef02b8ad9f175d52d9e9e19c46f'
DEST = HERE/'score233.json'


def load():
    check(a.c.digest(z.DATA)==LOCK)
    data = json.loads(zlib.decompress(b64decode(z.DATA.read_bytes().strip(),validate=True)))
    check(data['pins']==z.pins() and tuple(data['columns'])==z.COLUMNS)
    check(data['original_delivery'] is data['corporate'] is None)
    check(len(data['records'])==576)
    return data['records']


def rebuild(rec,refs,idx,mode,faults,model):
    """No worker or dispatch calls. Rebuild views using complete earlier groups.

    Determine confirmation directly from the client time for the issuing
    operation. Compare lineage with roles only for audit.
    """
    aliases,actors,issued,services = {},{},{},{}
    returned = {c['actual_response_binding']['request_id']: round(c['time_s']*1e9)
                for c in rec['clients']}
    confirmed = evidence(rec['events'])
    rows = f.m.incoming(rec)
    mask = iter(f.m.losses(len(rows),mode.removeprefix('both_'),idx))
    history = [(),()]
    last = [-1,-1]
    spans = [None,None]
    prior = [None,None]
    output = []
    for at,part in groupby(enumerate(rows),lambda e:e[1][0]):
        g = list(part)
        old = aliases.copy()
        starts = issued.copy()
        members = [old.get(row[1][1],-1) for _,row in g]
        verbs = [[row[1][3] for (_,row),k in zip(g,members) if k==lane] for lane in (0,1)]
        group = []
        commit = [[],[]]
        for (j,(_, (req,x,(svc,path),v),(y,status))),lane in zip(g,members,strict=True):
            hidden = next(mask)
            op = v,services.setdefault(svc,len(services)),0 if hidden else handler(v,path)
            ok = lane>=0 and returned[starts[x]]<at
            actual = aliases.pop(x,len(aliases))
            if x!=y:
                issued.pop(x,None)
            issued.setdefault(y,req)
            aliases[y] = actual
            check(actual in (0,1) and (lane==-1 or lane==actual))
            check(2*abs(refs[j][0]-at*UNIT)<=UNIT and refs[j][8][:3]==(svc,path,v))
            check(actors.setdefault(actual,refs[j][2])==refs[j][2])
            check(j not in faults or ok)
            options = []
            for k in (0,1):
                if last[k]<0:
                    options.append((63,63))
                    continue
                prev = history[k] if at-last[k]<=GAP else ()
                pair = model.infer(prev,*op)
                if -1 not in members and all(w==v for w in verbs[k]):
                    pair = extend(pair,update(spans[k],v,at))
                if (pair[0]==49 and -1 not in members and len(verbs[k])==1
                        and prior[k] is not None and 0<at-prior[k]<=GAP
                        and op[2]==FORWARD and v=='POST'):
                    pair = 16,pair[1]
                options.append(pair)
            group.append((lane,ok,j in faults,options))
            commit[actual].append((op,None if hidden else status,req in confirmed))
        for k,events in enumerate(commit):
            if not events:
                continue
            if at-last[k]>GAP:
                history[k] = ()
            last[k] = at
            v = events[0][0][0]
            spans[k] = update(spans[k],v,at) if len({op[0] for op,_,_ in events})==1 else None
            prior[k] = None
            for (method,service,kind),status,joined in events:
                value = 0 if status is None else 1 if 200<=status<300 else 2
                history[k] = (*history[k],(METHOD[method],value,service*COUNT+kind))[-DEPTH:]
                if len(events)==1 and value==1 and kind==FORWARD and method=='POST' and joined:
                    prior[k] = at
        output.append(group)
    check(len(actors)==len(set(actors.values())))
    return output


def validate(record,groups,arm,corrupt,nbytes):
    log,bins = record
    totals,flat = Counter(),[]
    for (dispatch,entries),expected in zip(log,groups,strict=True):
        check(type(dispatch) is int and dispatch>=0)
        for row,(lane,ok,fault,choices) in zip(entries,expected,strict=True):
            src,worker,bound,main,fixed,entered,selected,use,end,size = row
            check(all(type(x) is int for x in row))
            check(src==lane and worker==(1-lane if corrupt and fault else lane))
            check(bound==(lane if ok and arm!='control' else -1))
            permitted = worker>=0 and (arm=='claim' or
                        (arm=='checked' and worker==bound))
            check((main,fixed)==(choices[worker] if permitted else (63,63)))
            check(dispatch<=entered<=selected<=use<=end and size==nbytes)
            totals[worker,main,fixed] += size
            flat.append(row)
    check(bins==sorted([*key,v] for key,v in totals.items()))
    return flat


def timely(row,ctl):
    return row[6]<min(row[7],ctl[7]) and row[8]<GAP


def passed(n,c,e):
    return n>0 and 5*c>=4*n and 20*e<=n


def audit(root):
    records = load()
    verified = t.sealed()['jobs']
    model = TaskModel(json.loads(f.MODEL.read_bytes()))
    stats = defaultdict(lambda:defaultdict(Counter))
    changes = defaultdict(lambda:defaultdict(Counter))
    runs = defaultdict(list)
    times = defaultdict(lambda:defaultdict(list))
    links = defaultdict(Counter)
    for i,rec in enumerate(f.m.source(root)):
        refs = t.prior.reference(rec)
        pairs,first = t.prior.groups(refs)
        for mode in z.MODES:
            key = f'{i}/{mode}'
            faults = set(verified[key]['faults'])
            groups = rebuild(rec,refs,i,mode,faults,model)
            if mode=='clean':
                for ref,(lane,ok,fault,_) in zip(refs,(x for g in groups for x in g),strict=True):
                    for tag in ('all',f'q{ref[3]}'):
                        links[tag].update(n=1,server=int(lane>=0),verified=int(ok),
                                          delayed=int(lane>=0 and not ok),change=int(fault))
            for repeat in range(2):
                for size in z.SIZES:
                    length = len(zlib.compress(z.BODY[:size]))
                    prefix = f'{mode}/{repeat}/{size}'
                    normal = {}
                    for corrupt in (0,1):
                        stem = f'{prefix}/{corrupt}'
                        for arm in z.ARMS:
                            k = f'{stem}/{arm}'
                            rows = validate(records.pop(f'{i}/{k}'),groups,arm,corrupt,length)
                            if arm=='control':
                                ctl = rows
                                continue
                            if not corrupt:
                                normal[arm] = rows
                            ok = [timely(r,b) for r,b in zip(rows,ctl,strict=True)]
                            for r,b in zip(rows,ctl):
                                for name,dt in zip(('entered','selected','use','end','control_use'),
                                                   (*r[5:9],b[7])):
                                    times[k][name].append(dt)
                            for pos,cut in ((3,'main'),(4,'fixed')):
                                group = stats[k+'/'+cut]
                                run = [Counter() for _ in range(6)]
                                good = []
                                for j,(r,ref) in enumerate(zip(rows,refs,strict=True)):
                                    q = ref[3]
                                    bit = 1<<q
                                    value = r[pos]
                                    old = normal[arm][j][pos]
                                    right = value==bit
                                    excluded = not value&bit
                                    unit = dict(n=1,correct=int(right),timely=int(right and ok[j]),
                                                excluded=int(excluded),ambiguous=int(value.bit_count()>1),
                                                edge_excluded=int(excluded and ref[5]))
                                    good.append(bool(unit['timely']))
                                    run[q].update(unit)
                                    tags = ['all',f'q{q}']
                                    if j in first:
                                        tags.extend(('first',f'first_q{q}'))
                                    if j in faults:
                                        tags.append('shifted')
                                    if r[0]<0:
                                        tags.append('unbound')
                                    elif r[2]<0:
                                        tags.append('delayed')
                                    for tag in tags:
                                        group[tag].update(unit)
                                    if corrupt:
                                        delta = dict(n=1,affected=int(j in faults),
                                                     lost=int(old==bit and not right),
                                                     gained=int(old!=bit and right),
                                                     new_excluded=int(bool(old&bit) and excluded),
                                                     repaired=int(not old&bit and bool(value&bit)),
                                                     changed=int(value!=old))
                                        for tag in ('all',f'q{q}'):
                                            changes[prefix+'/'+arm+'/'+cut][tag].update(delta)
                                        if j not in faults:
                                            check(value==old)
                                for q,left,right,_ in pairs:
                                    for tag in ('pair',f'pair_q{q}'):
                                        group[tag].update(n=1, timely=int(good[left] and good[right]),
                                            correct=int(rows[left][pos]==1 and rows[right][pos]==1<<q),
                                            excluded=int(not rows[left][pos]&1 or not rows[right][pos]&(1<<q)))
                                runs[k+'/'+cut].append([[v['n'],v['timely'],v['excluded']] for v in run])
    check(not records)
    for k,g in stats.items():
        check((g['all']['n'],g['first']['n'],g['pair']['n'])==(6088,93,524))
        check((g['delayed']['n'],g['unbound']['n'],g['shifted']['n'])==(9,151,406))
        g['passed'] = [q for q in range(6) if passed(*(g[f'q{q}'][u] for u in ('n','timely','excluded')))]
        full = [run for run in runs[k] if all(n for n,_,_ in run)]
        check(len(full)==4)
        g['full_pass'] = sum(all(passed(*r) for r in run) for run in full)
    latency = {k:{name:[percentile2(values,50),percentile2(values,95)] for name,values in v.items()}
               for k,v in times.items()}
    return dict(records=LOCK,script=a.c.digest(Path(__file__)),stats=stats,runs=runs,
                doubled_median_p95_ns=latency,links=links,changes=changes,
                original_delivery=None, corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,audit(Path(sys.argv[1])),len(sys.argv)==3))
