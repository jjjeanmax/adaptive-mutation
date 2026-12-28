"""Bounds on publication, worker access and use under all preceding clocks."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
from unittest.mock import patch

import live272b as trial
import score270d as old
from score270d import HERE, a, check, t, reference, run, stages268, sql

DEST = HERE/'score272b.json'
LOCK = '21a7c013542b2b6589dcbffd83e56ee333c9849ee4b9d0faabd5f7b1f10c9005'
FIELDS = ('possible','certain','read','done')
VARIANTS = ('local','strict','strict_padded')


def evaluator():
    # The common validator is 270B. Traverse every earlier archive through 270D.
    current = old.evaluator()
    current.prior, current.trial, current.LOCK = old.evaluator(),trial,LOCK
    return current


def bounds(row,stamp,margin=0):
    """Clock bounds on the time a pending read could first succeed for this job."""
    pos,issue,mask,left,right = stamp
    check((pos,issue,mask)==(row[4],row[8],row[-4]))
    check(type(margin) is int and margin>=0 and issue<=left<=right<=row[11])
    arrival,probe,got,hit = row[5],row[6],row[12],row[-1]
    # The final failed nonblocking acquire cannot have begun after publication.
    # An audit read after work is an upper bound only. Never count it as a hit.
    low = left if hit else max(left,probe)
    high = min(right,got)
    check(low<=high)
    return max(arrival,issue,low-margin),max(arrival,high+margin)


def diagnose(row,stamp,q,deadline,actual,margin=0):
    lo,hi = bounds(row,stamp,margin)
    hit,probe,got = row[-1],row[6],row[12]
    correct = row[-4]==1<<q
    certain = correct and hi<deadline
    possible = correct and lo<deadline
    read = bool(correct and hit and row[8]<got<deadline)
    check(not actual or read)
    # Padded bounds are a sensitivity control, even for known reads.
    check(margin or not read or certain)
    lost = certain and not read
    c = Counter(n=1,correct=int(correct),possible=int(possible),certain=int(certain),
                late=int(correct and not possible),straddles=int(possible and not certain),
                read=int(read),done=int(actual),read_without_record=int(read and not actual),
                receipt_tie=int(correct and hit and got==row[8]),
                available_unread=int(lost),probes_exhausted=int(lost and not hit),
                probe_late=int(lost and hit and probe>=deadline),
                probe_in_time=int(lost and hit and probe<deadline),
                remaining_after_arrival=int(correct and max(row[5],row[8])<deadline),
                command_or_issue_late=int(correct and max(row[5],row[8])>=deadline),
                in_publication_late=int(correct and max(row[5],row[8])<deadline<=lo))
    check(c['late']==c['command_or_issue_late']+c['in_publication_late'])
    if not margin:
        check(c['certain']==c['read']+c['available_unread'])
    check(c['available_unread']==c['probes_exhausted']+c['probe_late']+c['probe_in_time'])
    return c


def inspect(current,root,base):
    refs = [reference(rec) for rec in a.ARCH.m.source(root)]
    signals = current.read()['signals']
    stats = defaultdict(lambda:dict(all=Counter(),first=Counter(),full=Counter(),
                    below=Counter(),deficit=Counter(),passed=Counter(),failed=[],cells=[]))
    intervals = defaultdict(lambda:defaultdict(list))
    for i,mode,size,rows,previous,limits in current.batches():
        key = f'{mode}/{size}'
        first = current.groups(refs[i])[1]
        point = trial.brackets(signals.pop(f'{i}/{key}'))
        cells = {v:[Counter() for q in range(6)] for v in VARIANTS}
        for j,(r,b,p,v,stamp) in enumerate(zip(rows,previous,limits,refs[i],point,strict=True)):
            q = v[3]
            base_flags = current.evaluate(r,b,p,q)
            local = min(*r[:4],r[7],run.LIMIT)
            cut = min(local,p)
            for name in VARIANTS:
                actual = base_flags['on_time' if name=='local' else 'strict']
                c = diagnose(r,stamp,q,local if name=='local' else cut,actual,
                             margin=1000 if name=='strict_padded' else 0)
                c.update(excluded=base_flags['excluded'],used_excluded=base_flags['accepted_excluded'])
                group = stats[key+'/'+name]
                group['all'].update(c)
                if j in first:
                    group['first'].update(c)
                cells[name][q].update(c)
            lo,hi = bounds(r,stamp)
            counter = intervals[key]
            counter['release_width'].append(stamp[4]-stamp[3])
            counter['available_width'].append(hi-lo)
            if r[-1]:
                counter['wait_to_probe_min'].append(max(0,r[6]-hi))
                counter['wait_to_probe_max'].append(max(0,r[6]-lo))
                counter['wait_to_read_min'].append(r[12]-hi)
                counter['wait_to_read_max'].append(r[12]-lo)
        for name,parts in cells.items():
            if not all(parts):
                continue
            group = stats[key+'/'+name]
            below = Counter()
            for q,c in enumerate(parts):
                need = (4*c['n']+4)//5
                violates = 20*max(c['excluded'],c['used_excluded'])>c['n']
                group['full'].update(c)
                for k in FIELDS:
                    group['deficit'][k]+=max(0,need-c[k])
                    below[k]+=int(c[k]<need or violates)
                group['cells'].append(dict(i=i,q=q,need=need,**c))
                if c['done']<need or violates or c['certain']<need:
                    group['failed'].append(dict(i=i,q=q,need=need,**c))
            for k in FIELDS:
                group['passed'][k]+=int(not below[k])
            group['below'].update(below)
    check(not signals and len(stats)==12)
    for k,data in stats.items():
        key,_,mode=k.rpartition('/')
        kind='on_time' if mode=='local' else 'strict'
        check(len(data['cells'])==24 and data['full']['n']==2311 and data['all']['n']==6088 and data['first']['n']==93)
        check(data['passed']['done']==base['full_pass'][key][kind])
        for series in ('first','all'):
            check(data[series]['done']==base['calls'][key][series][kind])
    return stats,{k:{name:stages268.summarize(values) for name,values in part.items()}
                  for k,part in intervals.items()}


def score(root):
    current = evaluator()
    with patch.object(stages268,'boundary',old.boundary):
        result = current.score(root)
    outcome,timing = inspect(current,root,result)
    result.update(wrapper=a.c.digest(Path(__file__)),availability=outcome,intervals_ns=timing)
    return result


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    root = Path(sys.argv[1])
    print(t.verify_or_write(DEST,score(root),len(sys.argv)==3))
    with patch.object(sql,'SERIES',sql.SERIES+('270d','272b')):
        sql.audit(root)
