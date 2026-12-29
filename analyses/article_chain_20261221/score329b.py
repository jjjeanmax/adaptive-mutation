"""Join the sealed 329B predictions to archived references. No new measurement."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import score329 as audit
import capture329b as trial
from score329 import cap, check, digest, FULL, MODES, VIEWS, old, metadata

DEST = HERE/'scores329b.json'
PIN = '25edbb8f2f6bab021fc3ca2bb17e04ceb49e99109edd9e2380b9156e2885bbfa'
REFERENCE = 'a1891f2baf79b5271ced86e91eb4c8c179edd9ac3e5111bec0996947283437f1'
SCORER = 'b5157b7962ee272dc3a826e7583a771e9cfd999ab908bcdd0a96aa305859042d'


def sealed(pin):
    check(digest(trial.DEST)==pin==PIN and digest(audit.DEST)==REFERENCE)
    check(digest(trial.prior.DEST)==trial.PREVIOUS and digest(old.v.DEST)==old.PIN)
    check(digest(Path(audit.__file__))==SCORER)
    fresh = json.loads(trial.DEST.read_bytes())
    independent = json.loads(trial.prior.DEST.read_bytes())
    shared = json.loads(old.v.DEST.read_bytes())
    check(fresh['pins']==trial.pins() and independent['pins']==trial.prior.pins())
    check(fresh['base']==independent['base']==old.PIN and fresh['previous']==trial.PREVIOUS)
    check(fresh['binary']==independent['binary'] and fresh['controls']==independent['controls'])
    columns, counts = {}, Counter()
    for i in range(12):
        for mode in MODES:
            key = f'{i}/{mode}'
            x = cap.unpack(shared['records'].pop(key))[1::5]
            y = cap.unpack(independent['records'].pop(key))
            z = cap.unpack(fresh['records'].pop(key))
            check(len(x)==len(y)==len(z) and 1<=min(z)<=max(z)<=63)
            row = fresh['checks'].pop(key)
            check(row['n']==len(z) and not row['changed_before_fault'])
            check(row['changed']==sum(a!=b for a,b in zip(y,z)))
            check(row['incoming']==row['used']+row['queued'])
            check(row['arrived_receipts']==row['incoming']+row['discarded'])
            check(row['after_fault']==row['live_after_fault']+row['quarantine'])
            counts.update(row)
            columns[i,mode] = x,y,z
    check(counts==fresh['totals'] and counts['streams']==588 and counts['n']==298312)
    check(not fresh['checks'] and not any(doc['records'] for doc in (shared,independent,fresh)))
    return columns,counts,audit.controls(shared['controls'],fresh['controls'])


def compare(refs_by_record, inputs, against, previous):
    archive = {view:audit.assess(refs_by_record,inputs,view,'split') for view in VIEWS}
    positions, changes, masks = Counter(), Counter(), Counter()
    shifts = {scope:defaultdict(Counter) for scope in ('all','full')}
    routine = defaultdict(Counter)
    changed_role = Counter()
    for (i,mode),(base,values) in inputs.items():
        refs,_,first,views,spans = refs_by_record[i]
        for scope in (('all','full') if i in FULL else ('all',)):
            audit.transitions(shifts[scope],refs,spans,base,values)
        for j,(r,b,x) in enumerate(zip(refs,base,values,strict=True)):
            if r[2]=='legit':
                check(views['primary'][j]==views['ordered'][j]==0)
                data = audit.count(b,x,0)
                data.update(before_correct=int(b==1),before_excluded=int(not b&1))
                for scope in (('all','full') if i in FULL else ('all',)):
                    routine[scope].update(data)
            if b==x:
                continue
            positions[i,j] += 1
            changed_role[r[2]] += 1
            masks[f'{b}->{x}'] += 1
            for view in VIEWS:
                q = views[view][j]
                changes[view+'/first'] += j in first
                changes[view+'/same_return'] += r[0]==r[9]
                changes[view+'/at_transition'] += r[5] and r[2]=='agent'
                changes[view+'/routine_exclusion'] += r[2]=='legit' and not x&1
                check(q in range(6))
    check(routine['all']['n']==4319*49 and routine['full']['n']==1464*49)
    for view in VIEWS:
        saved = previous['archive'][view+'/'+against]
        row = archive[view]
        check(row['totals']['changed']==sum(positions.values()))
        for field in ('totals','full','pairs'):
            a,b = saved[field],row[field]
            check(a['n']==b['n'] and a['correct']+b['gained']-b['lost']==b['correct'])
            if field!='pairs':
                check(a['excluded']+b['new_exclusions']-b['saved']==b['excluded'])
        for q,(a,b) in enumerate(zip(saved['by_phase'],row['by_phase'],strict=True)):
            check(a['correct']+b['gained']-b['lost']==b['correct'])
            check(a['excluded']+b['new_exclusions']-b['saved']==b['excluded'])
    for scope,group in shifts.items():
        for name,row in group.items():
            ref = previous['transitions'][scope+'/'+against][name]
            check(all(ref[k]==row[k] for k in ('n','observed','inside','window')))
            check(ref['correct_before_time']+row['gained']-row['lost']==row['correct_before_time'])
            check(ref['correct_before_return']+row['gained_return']-row['lost_return']
                  ==row['correct_before_return'])
    ok = all(row['passes']==49 and row['totals']['lost']==0 and
             row['totals']['new_exclusions']==0 for row in archive.values())
    return dict(archive=archive,transitions=shifts,routine=routine,archive_gate_without_time=ok,
                changed_requests=len(positions),changed_records=len({i for i,j in positions}),
                changed_full_requests=sum(i in FULL for i,j in positions),
                changed_mask_counts=masks,changed_roles=changed_role,changed_details=changes,
                repeated_modes={str(k):n for k,n in Counter(positions.values()).items()})


def run(root, pin):
    columns, checks, controls = sealed(pin)
    previous = json.loads(audit.DEST.read_bytes())
    check(previous['forecasts']==trial.PREVIOUS and previous['code']==SCORER)
    check(previous['controls']==controls)
    # First reference lookup. Neither roles nor boundaries affect demultiplexing.
    records = []
    for rec,entry in zip(cap.a.ARCH.m.source(root),metadata(root),strict=True):
        refs,pairs,first,views = entry
        records.append((refs,pairs,first,views,audit.windows(rec,refs,first,views)))
    check(len(records)==12)
    out = {}
    for j,key in enumerate(('shared','split')):
        data = {k:(m[j],m[2]) for k,m in columns.items()}
        out[key] = compare(records,data,key,previous)
    check(out['split']['archive']['primary']['totals']['changed']==checks['changed'])
    check(digest(trial.DEST)==PIN and digest(audit.DEST)==REFERENCE)
    return dict(forecasts=PIN,previous=REFERENCE,shared=old.PIN,split=trial.PREVIOUS,
                code=digest(Path(__file__)),measured_latency=None,transport=checks,
                controls=controls,against=out,archive_gate_without_time=all(
                    row['archive_gate_without_time'] for row in out.values()))


if __name__=='__main__':
    check(len(sys.argv) in (3,4) and sys.argv[3:] in ([],['--write']))
    print(cap.t.verify_or_write(DEST,run(Path(sys.argv[1]),sys.argv[2]),len(sys.argv)==4))
