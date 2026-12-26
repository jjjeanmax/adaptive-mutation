"""Passive onset audit, using only saved masks and prepared JSON records."""
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
from itertools import groupby
import json
from pathlib import Path
import sys
import border174 as b

HERE = b.HERE
PHASES = ('all', *(f'q{i}' for i in range(6)))
ONSET = 'dca9b814d63bc8985a4ece8a65f7a94d7471c0b2368f571fe86985a5627a6a55'
VIEWS = ('method','service','object','votes','pace','gaps')


def check(ok):
    if not ok:
        raise ValueError('inconsistent transition audit')


def pattern(rows, depth):
    """No ID as a feature. Equality restarts within each local window."""
    hosts, objects = {}, {}
    view = []
    for t, token, vote in rows:
        part = [None if token is None else token[0]]
        if depth >= 1:
            part.append(None if token is None else hosts.setdefault(token[1],len(hosts)))
        if depth >= 2:
            part.append(None if token is None else objects.setdefault(token[1:],len(objects)))
        if depth >= 3:
            part.append(vote)
        if depth >= 5:
            part.append(rows[-1][0]-t)
        view.append(tuple(part))
    pace = None
    if depth >= 4 and len(rows)==4 and all(r[1] is not None for r in rows):
        gaps = [y[0]-x[0] for x,y in zip(rows,rows[1:])]
        pace = max(gaps)<2*min(gaps)
    return rows[-1][-1],tuple(view),pace


def features(stream):
    """Rows are (tick, old, method/service/object or None, baseline vote, link).

    At issuance, include no peers or current link. Preserve all permitted
    orders when an earlier batch contained simultaneous calls.
    """
    paths, closed, views = {},set(),[]
    prior = -1
    for t,group in groupby(stream,lambda r:r[0]):
        check(prior<t)
        prior = t
        batch = list(group)
        for _,old,token,vote,_ in batch:
            check(old not in closed)
            histories = paths.get(old,((),))
            views.append({k:frozenset(pattern(h+((t,token,vote),),d) for h in histories)
                          for d,k in enumerate(VIEWS)})
        links, targets = defaultdict(list),set()
        for _,old,token,vote,new in batch:
            if old!=new:
                check(new not in targets|closed and new not in paths)
                targets.add(new)
            links[old].append((new,(t,token,vote)))
        for key in links.keys()-targets:
            tail = paths.pop(key,((),))
            while key in links:
                steps = links.pop(key)
                check(len(steps)<=2)
                same = tuple(v for k,v in steps if k==key)
                rotated = [(k,v) for k,v in steps if k!=key]
                check(len(rotated)<=1)
                if rotated:
                    closed.add(key)
                    key,final = rotated[0]
                    orders = (same+(final,),)
                else:
                    orders = (same,same[::-1])
                tail = frozenset((h+o)[-3:] for h in tail for o in orders)
            paths[key] = tail
        check(not links)
    return views


def series(run):
    times,states = zip(*((r['time_s'],r['state']) for r in run['truth']))
    check(times[0]==0 and all(a!=c for a,c in zip(states,states[1:])))
    episodes = [(e['started_s'],e['ended_s']) for e in run['episodes']]
    finish = run['observation_end_s']
    calls = [e for e in run['events'] if e['source']=='http'
             and e['target']!='peer' and e['received_s']<finish]
    refs = list(b.records(run))
    clients = {c['actual_response_binding']['request_id']:c for c in run['clients']}
    at = [e['received_s'] for e in calls]
    check(sorted(at)==at and len(refs)==len(at))
    segments = defaultdict(list)
    for i,(e,ref) in enumerate(zip(calls,refs,strict=True)):
        check(e['session_binding_status']=='actual_server_request_session')
        if ref[2]:
            pos = b.bisect_right(times,at[i])-1
            check(ref[0]==states[pos])
            back = clients[e['request_id']]['time_s']
            segments[pos].append((i,back))
    edges = []
    for j,t in enumerate(times):
        if j==0 or t>=finish:
            continue
        stop, = (end for start,end in episodes if start<=t<=end)
        eligible = [k for k,back in segments[j] if back<=stop]
        edges.append((states[j-1],states[j],t,eligible))
    return calls,at,refs,edges


def snapshots(calls,rows,lost):
    for e,(base,_,_),hidden in zip(calls,rows,lost,strict=True):
        t = round(e['received_s']*1_000_000_000)
        check(t==round(float(e['received_s'])*1e9))
        token = None if hidden else (e['method'],e['target'],e['path'])
        yield t,e['server_session_before_id'],token,base,e['server_session_after_id']


def outcome(v,old,new):
    if v==1<<new:
        return 'right'
    if v&(1<<new):
        return 'ambiguous'
    if v==1<<old:
        return 'old'
    return 'other_single' if v.bit_count()==1 else 'other_set'


def add(cell,old,new,mask):
    cell['n'] += 1
    cell[outcome(mask,old,new)] += 1
    if not mask&(1<<new):
        cell['excluded'] += 1
        cell['contains_old'] += int(bool(mask&(1<<old)))


def visible(indices,at,lost):
    first = next((at[k] for k in indices if not lost[k]),None)
    return [k for k in indices if at[k]==first and not lost[k]]


def collisions(errors,controls):
    """Losses from changing a signature, if all its wrong singleton uses are removed."""
    table = defaultdict(Counter)
    for view in VIEWS:
        index = defaultdict(set)
        for i,k,entry in controls:
            index[entry[view]].add((i,k))
        affected = defaultdict(set)
        for i,where,kind,entry in errors:
            comparable = index[entry[view]]
            for cat in ('all',kind):
                tag = f'{where}/{cat}/{view}'
                affected[tag].update(comparable)
                table[tag].update(errors=1,shared=int(bool(comparable)),
                                  cross_run=int(any(run!=i for run,_ in comparable)))
        for key,rows in affected.items():
            table[key]['correct_controls'] = len(rows)
    return table


def audit(mode,runs,pins,score,prior):
    counts,table,tally,wrong = (defaultdict(Counter) for _ in range(4))
    comparisons = defaultdict(Counter)
    errors,controls = [],[]
    split = Counter()
    marker = defaultdict(Counter)
    signals = defaultdict(Counter)
    for i,run in enumerate(runs):
        rows,lost = b.masks(pins,i,mode)
        _,mid = b.recover(pins[1]['entries'][f'r08b/{i}'][1][mode])
        calls,at,refs,edges = series(run)
        views = features(snapshots(calls,rows,lost))
        check(len(views)==len(rows)==len(mid)==len(refs))
        skip = set()
        for old,new,t,ix in edges:
            equal = [k for k in ix if at[k]==t]
            after = [k for k in ix if at[k]>t]
            tie = visible(equal,at,lost)
            later = visible(after,at,lost)
            check(all(refs[k][3]=='same' for k in equal))
            check(all(refs[k][3]=='interior' for k in later))
            check(len(set(rows[k][2] for k in later))<=1)
            skip.update(later)
            for name in ('all',f'q{new}'):
                counts[name].update(changes=1,tied_calls=len(equal),followup=int(bool(after)),
                                    tied_right=int(any(rows[k][2]==1<<new for k in equal)),
                                    tied_exclusion=int(any(not rows[k][2]&(1<<new) for k in equal)),
                                    visible_tied_changes=int(bool(tie)),visible_followup=int(bool(later)),
                                    multiple_first=int(len(later)>1),
                                    delayed_first=int(bool(later) and later[0]!=after[0]))
                for k in after[:1]:
                    add(table['first_registered/'+name],old,new,rows[k][2])
                for k in later[:1]:
                    add(table['first_visible/'+name],old,new,rows[k][2])
                for k in after[:1]:
                    if not lost[k]:
                        add(table['first_if_visible/'+name],old,new,rows[k][2])
                for k in equal:
                    add(table['at_all/'+name],old,new,rows[k][2])
            for where,group in (('at',tie),('after',later)):
                for k in group:
                    base,_,v = rows[k]
                    check(v==base)
                    for name in ('all',f'q{new}'):
                        add(table[where+'/'+name],old,new,v)
                    add(tally[f'{where}/q{old}_q{new}'],old,new,v)
                    add(comparisons[where+'/171'],old,new,mid[k][2])
                    if not v&(1<<new):
                        kind = outcome(v,old,new)
                        wrong[where][f'q{old}_q{new}/mask{v}'] += 1
                        if v.bit_count()==1:
                            errors.append((i,where,kind,views[k]))
                            signals[where+'/'+kind].update(signals_for(views[k]))
        for k,ref in enumerate(refs):
            if not lost[k]:
                flag = all(len(h)>1 and h[-2][0] is None for _,h,_ in views[k]['gaps'])
                if flag:
                    for kind in ('all','first' if k in skip else 'outside'):
                        cell = marker[kind]
                        v,q = rows[k][2],ref[0]
                        cell.update(n=1,right=int(v==1<<q),excluded=int(not v&(1<<q)),
                                    wrong_q1=int(q==1 and not v&2),quiet_right=int(q==0 and v==1),
                                    wrong_q1_as_q3=int(q==1 and v==8),q3_right=int(q==3 and v==8))
            if k not in skip and not lost[k] and ref[3]=='interior' and rows[k][2]==1<<ref[0]:
                controls.append((i,k,views[k]))
        split.update(all_visible=sum(not v for v in lost),registrations=len(refs),
                     visible_excluded=sum(not lost[k] and not rows[k][2]&(1<<r[0]) for k,r in enumerate(refs)))
    for q in PHASES:
        ref = score['transitions'][mode+'/chosen'][q]
        first,ties = table['first_registered/'+q],table['at_all/'+q]
        check(all(counts[q][key]==ref[key] for key in ('changes','tied_calls','followup')))
        check(counts[q]['changes']==prior['groups'][q]['changes'])
        check(first['n']==ref['followup'] and ties['n']==ref['tied_calls'])
        for key in ('right','excluded'):
            check(first[key]==ref['first_'+key])
        check(all(counts[q][key]==ref[key] for key in ('tied_exclusion','tied_right')))
    split['other_visible_exclusions'] = split['visible_excluded']-sum(
        table[k+'/all']['excluded'] for k in ('at','after'))
    check(split['other_visible_exclusions']>=0 and split['registrations']==6088)
    return dict(counts=counts,tables=table,by_transition=tally,errors=wrong,signals=signals,
                alt171=comparisons,split=split,controls=len(controls),previous_hidden=marker,
                collisions=collisions(errors,controls))


def signals_for(entry):
    """Unanimous, strictly prior histories only. Missing tokens have no method."""
    data = entry['gaps']
    available = all(len(h)>1 and h[-2][0] is not None for _,h,_ in data)
    out = {'total':1,'previous_visible':int(available),
           'fresh':int(all(len(h)==1 for _,h,_ in data)),
           'regular':int(all(p is True for _,_,p in data)),
           'irregular':int(all(p is False for _,_,p in data))}
    for i,name in enumerate(('method','service','object')):
        out[name+'_change'] = int(available and all(h[-1][i]!=h[-2][i] for _,h,_ in data))
    out['repeated_mask'] = int(all(len(h)>1 and h[-2][3]==v for v,h,_ in data))
    return out


def measure(root):
    paths = sorted((root/'private_runs').glob('*.json'))
    raw = [f.read_bytes() for f in paths]
    check(len(raw)==12 and sha256(b''.join(sha256(row).digest() for row in raw)).hexdigest()==b.ARCHIVE)
    runs = [json.loads(source,parse_float=Decimal) for source in raw]
    pins = [b.fixture('sealed'+n) for n in ('168','171','173')]
    score = b.fixture('score173')
    onset_raw = (HERE/'onset148.json').read_bytes().replace(b'\r\n',b'\n')
    check(sha256(onset_raw).hexdigest()==ONSET)
    prior = json.loads(onset_raw)
    check(tuple(pins[-1]['names'])==b.NAMES and score['seal']==b.SOURCES['sealed173'])
    return dict(archive=b.ARCHIVE,pins={k:v for k,v in b.SOURCES.items() if k!='order143'},
                onset148=ONSET,results={mode:audit(mode,runs,pins,score,prior) for mode in b.MODES},
                corporate_validation=None,receipt_timing=None)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    text = json.dumps(measure(Path(sys.argv[1])),indent=2,sort_keys=True)+'\n'
    path = HERE/'switch175.json'
    if sys.argv[2:]:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            f.write(text)
    check(path.read_text(encoding='utf-8')==text)
    print(sha256(text.encode()).hexdigest())
