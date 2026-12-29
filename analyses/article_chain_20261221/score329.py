"""Passive archive comparison only. python -I -B score329.py ROOT SHA [--write]."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture322 as cap
import capture329 as trial
import live326t as old
from capture322 import FULL, MODES, check, digest
from score294 import metadata
from score259 import intervals, LIMIT, UNIT

DEST = HERE / 'scores329.json'
ARMS = ('shared','split')
VIEWS = ('primary','ordered')
PREVIOUS = {'scores326c.json':'5eaf480161b3a9711d8e2d7185652164a0cf9ed8571e991c07957cb31cc3d2fd',
            'scores327.json':'148d0a42529ae5f5066abd959b551ad928daedfd8c22a2f9cd5d5ffafeb4c998'}


def previous(name):
    raw = (HERE / name).read_bytes().replace(b'\r\n', b'\n')
    check(sha256(raw).hexdigest()==PREVIOUS[name])
    return json.loads(raw)


def count(before, now, q):
    bit = 1 << q
    a, b = before==bit, now==bit
    x, y = not before & bit, not now & bit
    return dict(n=1, correct=int(b), excluded=int(y), uncertain=int(not b and not y),
                changed=int(before!=now), lost=int(a and not b), gained=int(b and not a),
                new_exclusions=int(y and not x), saved=int(x and not y))


def passes(g):
    return g['n']>0 and 5*g['correct']>=4*g['n'] and 20*g['excluded']<=g['n']


def controls(original, candidate):
    """The first four positions have no stored 326C reference column."""
    out = {}
    check(set(candidate)=={'opened','missing'})
    for mode, batches in candidate.items():
        check(len(original[mode])==len(batches)==450)
        for arm in ARMS:
            whole, by_position = Counter(), [Counter() for _ in range(5)]
            for prior, row in zip(original[mode], batches, strict=True):
                check(len(prior)==5 and len(row)==9 and
                      all(type(x) is int and 1<=x<=63 for x in row))
                for pos,(saved,value) in enumerate(zip(prior,row[-5:],strict=True)):
                    base = saved[1]
                    data = count(base,base if arm=='shared' else value,0)
                    by_position[pos].update(data)
                    whole.update(data)
            check(whole['n']==2250)
            out[mode+'/'+arm] = dict(totals=whole, by_position=by_position, passes=passes(whole))
    return out


def windows(rec, refs, first, views):
    """Strictly interior positions on the changing actor's line only."""
    found, spans = set(), []
    for kind,q,start,end,indices in intervals(rec,refs):
        if kind!='change':
            continue
        eligible = [j for j in indices if start<refs[j][0]<end]
        check(all(refs[j][2]=='agent' and all(views[v][j]==q for v in VIEWS)
                  for j in eligible))
        if eligible:
            found.add(eligible[0])
        spans.append((q,min(end,start+LIMIT*UNIT),eligible))
    check(found==first)
    return spans


def transitions(group, refs, spans, base, current):
    for q,deadline,indices in spans:
        for which,seq in (('first',indices[:1]),('any',indices)):
            inside = [j for j in seq if refs[j][0]<deadline]
            usable = [j for j in inside if refs[j][0]<refs[j][9]]
            bit = 1 << q
            def hit(rows, candidates):
                return any(rows[j]==bit for j in candidates)
            a,b = hit(base,inside),hit(current,inside)
            x,y = hit(base,usable),hit(current,usable)
            data = dict(n=1,observed=int(bool(seq)),inside=int(bool(inside)),
                        window=int(bool(usable)),correct_before_time=int(b),
                        correct_before_return=int(y),lost=int(a and not b),
                        gained=int(b and not a),lost_return=int(x and not y),
                        gained_return=int(y and not x))
            for name in (which,f'{which}/{q}'):
                group[name].update(data)


def pairs(groups, refs, edges, labels, base, current, mode):
    for q,x,y,_ in edges:
        check(labels[x]==0 and labels[y]==q)
        pos = all(refs[j][0]<refs[j][1] for j in (x,y))
        prior = base[x]==1 and base[y]==1<<q
        left,right = current[x]==1,current[y]==1<<q
        good = left and right
        data = dict(n=1, correct=good, positive=pos, positive_correct=pos and good,
                    clean_n=mode=='clean', clean_correct=mode=='clean' and good,
                    left_correct=left,right_correct=right,
                    left_excluded=not current[x]&1,right_excluded=not current[y]&(1<<q),
                    left_changed=base[x]!=current[x],right_changed=base[y]!=current[y],
                    gained=good and not prior,lost=prior and not good)
        groups['all'].update(data)
        groups[str(q)].update(data)


def detailed(refs, first, labels, base, current):
    phases = [Counter() for q in range(6)]
    for j,(r,q,b,x) in enumerate(zip(refs,labels,base,current,strict=True)):
        g = count(b,x,q)
        edge = r[2]=='agent' and r[5]
        tied = r[0]==r[9]
        shared_tick = (j>0 and r[0]==refs[j-1][0]) or (j+1<len(refs) and r[0]==refs[j+1][0])
        g.update(positive=int(r[0]<r[1]),positive_correct=int(r[0]<r[1] and x==1<<q),
                 first=int(j in first),first_correct=int(j in first and x==1<<q),
                 first_changed=int(j in first and b!=x),edge=int(edge),
                 changed_edge=int(edge and b!=x),same_return=int(tied),
                 changed_same_return=int(tied and b!=x),shared_tick=int(shared_tick),
                 changed_shared_tick=int(shared_tick and b!=x))
        phases[q].update(g)
    return phases


def total(rows):
    out = Counter()
    for row in rows:
        out.update(row)
    check(out['correct']+out['excluded']+out['uncertain']==out['n'])
    return out


def assess(refs_by_record, columns, view, arm):
    by_phase = [Counter() for _ in range(6)]
    full = [Counter() for _ in range(6)]
    records = {str(i):Counter() for i in FULL}
    matched, failures = defaultdict(Counter), [0]*6
    failed_modes,failed_cells = set(),0
    for (i,mode),(base,split) in columns.items():
        refs,edges,first,views,_ = refs_by_record[i]
        labels = views[view]
        current = base if arm=='shared' else split
        pairs(matched,refs,edges,labels,base,current,mode)
        phases = detailed(refs,first,labels,base,current)
        fail = False
        for q,g in enumerate(phases):
            by_phase[q].update(g)
            if i in FULL:
                check(g['n']>0)
                full[q].update(g)
                records[str(i)].update(g)
                if not passes(g):
                    failures[q] += 1
                    fail = True
        if fail:
            failed_modes.add(mode)
            failed_cells += 1
    totals, four = total(by_phase), total(full)
    check(totals['n']==298312 and four['n']==113239 and four['first']==2352)
    check(matched['3']['n']==147 and matched['3']['clean_n']==3)
    return dict(totals=totals,by_phase=by_phase,full=four,full_by_phase=full,
                full_records=records,pairs=matched['3'],all_pairs=matched,
                passes=len(MODES)-len(failed_modes),passed_cells=len(FULL)*len(MODES)-failed_cells,
                failed_groups=failures,failed_modes=sorted(failed_modes))


def compare(saved, current):
    check(all(saved[field]==current[field] for field in ('n','correct','excluded')))


def verify(archive, changes, tests):
    earlier = previous('scores326c.json')
    full = previous('scores327.json')['arms']['fused']
    for mode in ('opened','missing'):
        compare(earlier['controls'][mode]['complete'],tests[mode+'/shared']['totals'])
    for view in VIEWS:
        base = archive[view+'/shared']
        old_view = earlier['archive'][view+'/complete']
        for before,g in zip(old_view['by_phase'],base['by_phase'],strict=True):
            compare(before,g)
        check(all(base['pairs'][k]==v for k,v in old_view['pairs'].items()))
        check(base['passes']==old_view['passes'])
        for q,g in enumerate(base['full_by_phase']):
            compare(full['totals'][f'{view}/{q}'],g)
        split = archive[view+'/split']
        for field in ('totals','full'):
            x,y = base[field],split[field]
            check(x['correct']+y['gained']-y['lost']==y['correct'])
            check(x['excluded']+y['new_exclusions']-y['saved']==y['excluded'])
    for scope in ('all','full'):
        for arm in ARMS:
            records = changes[scope+'/'+arm]
            for name,data in records.items():
                check(data['correct_before_return']<=data['correct_before_time']<=data['inside'])
                if scope=='full':
                    saved = full['transitions'][name]
                    check(all(data[k]==saved[k] for k in ('n','observed','inside','window')))
                    if arm=='shared':
                        check(data['correct_before_time']==saved['correct_before_time'])
            check(records['first']['n']==records['any']['n']==(108 if scope=='all' else 53)*49)


def run(root, pin):
    check(len(pin)==64 and digest(trial.DEST)==pin and digest(old.v.DEST)==old.PIN)
    result = json.loads(trial.DEST.read_bytes())
    original = json.loads(old.v.DEST.read_bytes())
    proof = json.loads(trial.old.DEST.read_bytes())
    check(result['pins']==trial.pins() and result['base']==old.PIN==proof['forecasts'])
    check(proof['binary']==result['binary'] and proof['disagreements']==0)
    check(original['names']==list(old.v.NAMES) and original['names'][1]=='complete')
    check(len(set(MODES))==49 and len(FULL)==4)
    columns,transport = {},Counter()
    for i in range(12):
        for mode in MODES:
            key = f'{i}/{mode}'
            base = cap.unpack(original['records'].pop(key))[1::5]
            current = cap.unpack(result['records'].pop(key))
            check(len(current)==len(base) and 1<=min(current)<=max(current)<=63)
            lanes, got, used, pending, fail, stop = result['checks'].pop(key)
            check(got==used+pending and 0<=lanes<=2 and 0<=fail<=len(base) and 0<=stop<=len(base))
            transport.update(streams=1,incoming=got,taken=used,queued=pending,
                             failed_positions=fail,stopped_positions=stop,
                             affected_streams=int(bool(fail or stop)))
            columns[i,mode] = base,current
    check(not original['records'] and not result['records'] and not result['checks'])
    tests = controls(original['controls'],result['controls'])
    # Read labels only after both sealed forecasts and the inventory are checked.
    refs_by_record = []
    for rec,entry in zip(cap.a.ARCH.m.source(root),metadata(root),strict=True):
        refs,pairs0,first,views = entry
        refs_by_record.append((refs,pairs0,first,views,windows(rec,refs,first,views)))
    check(len(refs_by_record)==12)
    archive = {view+'/'+arm:assess(refs_by_record,columns,view,arm)
               for view in VIEWS for arm in ARMS}
    changes = {scope+'/'+arm:defaultdict(Counter) for scope in ('all','full') for arm in ARMS}
    changed, multiplicity = Counter(), Counter()
    for (i,mode),(base,split) in columns.items():
        refs,_,_,_,spans = refs_by_record[i]
        for j,(b,x) in enumerate(zip(base,split,strict=True)):
            if x!=b:
                multiplicity[i,j] += 1
                changed[f'{b}->{x}'] += 1
        for arm,values in zip(ARMS,(base,split)):
            for scope in (('all','full') if i in FULL else ('all',)):
                transitions(changes[scope+'/'+arm],refs,spans,base,values)
    verify(archive,changes,tests)
    check(sum(changed.values())==archive['primary/split']['totals']['changed'])
    safe = all(row['passes']==49 and row['totals']['lost']==0 and
               row['totals']['new_exclusions']==0 for row in
               (archive[view+'/split'] for view in VIEWS))
    check(digest(trial.DEST)==pin and digest(old.v.DEST)==old.PIN and trial.pins()==result['pins'])
    return dict(forecasts=pin,base=old.PIN,code=digest(Path(__file__)),previous=PREVIOUS,
                controls=tests,archive=archive,transitions=changes,transport=transport,
                changed_requests=len(multiplicity),
                changed_full_requests=sum(i in FULL for i,j in multiplicity),
                changed_masks=changed,archive_gate_without_time=safe,measured_latency=None)


if __name__=='__main__':
    check(len(sys.argv) in (3,4) and sys.argv[3:] in ([],['--write']))
    print(cap.t.verify_or_write(DEST,run(Path(sys.argv[1]),sys.argv[2]),len(sys.argv)==4))
