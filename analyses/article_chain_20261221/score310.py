"""Verify the frozen local measurement against the separately implemented oracle."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from math import ceil
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture310 as c
from oracle310 import verify
from phase_release_scope import Binding, Permit, Part, Result, infer, protect_routine, _rank


def times(values):
    seq = sorted(values)
    return dict(n=len(seq),min=seq[0],median_low=seq[(len(seq)-1)//2],
                p95=seq[ceil(len(seq)*.95)-1],max=seq[-1])


def inputs(r):
    b = Binding(*r['binding'])
    permit = Permit(b,r['evidence']['copy_permit'])
    parts = tuple(Part(b,i,tuple(map(tuple,a))) for i,a in enumerate(r['parts']))
    return b,parts,permit


def project(row,other,counts,deltas):
    b,parts,auth = inputs(row)
    other_b,other_parts,other_auth = inputs(other)
    c.check(b!=other_b and b._replace(task=other_b.task)==other_b and auth.copy==other_auth.copy)
    c.check(auth.binding==b and row['file']==other['file']=='record')
    ref = verify(row['evidence'])
    truth,scope = ref
    t = row['times']
    start,lookup,admit,prepared,awake,dispatch,accept,opened,read,done = t
    c.check(t==sorted(t) and done<=row['received'])
    c.check(prepared<row['sent'] and prepared<row['tick'])
    if row['trigger']=='notification':
        c.check(row['sent']<=awake)
        trigger = 'summary'
    else:
        c.check(row['trigger']=='timer' and row['tick']<=awake)
        trigger = 'complete'
    for k,v in dict(compile=prepared-admit,wait=awake-prepared,entry=accept-dispatch,
                    total=accept-admit,from_catalog=accept-start,application_margin=opened-accept,
                    calculation=done-opened,receipt=row['received']-done,
                    after_read=row['received']-opened).items():
        deltas[k].append(v)
    ontime = prepared<dispatch<accept<min(opened,admit+250*c.MS)
    c.check(row['bytes']==[64,64])
    data = c.FLAT.pack(*row['evidence']['original'])
    c.check(sha256(data).hexdigest()==row['fingerprint']==other['fingerprint'])
    c.check(all(_rank(p.rows)==4 for p in parts))
    actual = infer(b,parts,auth,current=b,complete=True)
    c.check(list(actual)==row['prediction'])
    code,confidence = row['primary']
    c.check((code==6)==(confidence<8564) and protect_routine(code,actual)==row['mask'])
    tags = ('total',truth,scope,'/'.join(ref))
    for k in tags:
        ch = counts[k]
        ch['n'] += 1
        ch['noticed'] += row['notification']
        ch['wake_ok'] += trigger==truth
        ch['content_ok'] += actual.kind==truth
        ch['scope_ok'] += actual.scope==scope
        ch['timely_both'] += ontime and ref==(actual.kind,actual.scope)
        ch['outcome_recorded_250'] += done<row['received']<done+250*c.MS
        ch['early_primary_q1'] += code==1 and ontime
        ch['early_primary_q0'] += code==0 and ontime
        ch['early_guarded_q0'] += row['mask']==1 and ontime
        ch['excludes_q0'] += (row['mask']&1)==0
        ch['raw_excludes_q0'] += code not in (0,6)
        ch['entry_missing'] += not ontime
        ch['raw_unknown'] += code==6
        ch['after_q0_q1'] += row['mask']==3
        ch['after_unknown'] += row['mask']==63
    # Observable damage vs simultaneous errors. No reference is an input to infer.
    alt = dict(missing=infer(b,parts[1:],auth,current=b,complete=True),
               late_generation=infer(b,parts,auth,current=b._replace(generation=b.generation+1),complete=True),
               source_mismatch=infer(b,other_parts,auth,current=b,complete=True),
               stale_permit=infer(b,parts,other_auth,current=b,complete=True),
               no_closure=infer(b,parts,auth,current=b,complete=False),
               shared_error=infer(b,tuple(p._replace(binding=b) for p in other_parts),auth,
                                  current=b,complete=True))
    for name,value in alt.items():
        bucket = counts['diagnosis/'+name]
        bucket['unknown'] += (value==Result())
        bucket['wrong_kind'] += value.kind not in (truth,'unknown')
        bucket['wrong_scope'] += value.scope not in (scope,'unknown')
    # A post-hoc simpler comparison. Does the second part alone exceed
    # the four permitted sums? This does not certify complete recovery.
    second = parts[1].rows
    leaks = any(row[i]!=row[i+1] for row in second for i in range(0,8,2))
    counts['diagnosis/second_only']['same_kind_by_shortcut'] += (leaks==(truth=='complete'))
    return (truth,trigger==truth,ontime and ref==(actual.kind,actual.scope))


def main():
    raw = (HERE/'records310.json').read_bytes().replace(b'\r\n',b'\n')
    digest = sha256(raw).hexdigest()
    c.check(digest=='734d0888d7e56bed2c342468d3b9a36bcbf215c11b10614bb4013907a86462ff')
    src = json.loads(raw)
    # The sealed checksums use the LF bytes committed to Git. Allow Windows
    # checkout conversion while requiring exactly the same sources.
    c.check(set(src['inputs'])==set(c.FILES))
    for name,pin in src['inputs'].items():
        buf = (HERE/name).read_bytes().replace(b'\r\n',b'\n')
        c.check(sha256(buf).hexdigest()==pin)
    groups = defaultdict(list)
    counts = defaultdict(Counter)
    deltas = defaultdict(list)
    pairs = defaultdict(Counter)
    for row in src['records']:
        groups[row['block'],row['order']].append(row)
    c.check(set(groups)=={(i,j) for i in range(32) for j in range(4)})
    for a,b in groups.values():
        u = project(a,b,counts,deltas)
        v = project(b,a,counts,deltas)
        c.check({u[0],v[0]}=={'summary','complete'})
        label = 'same_trigger' if a['trigger']==b['trigger'] else 'different_trigger'
        for key in ('all',label):
            p = pairs[key]
            p['pairs'] += 1
            p['both_ok'] += u[2] and v[2]
            p['wake_both'] += u[1] and v[1]
            p['wake_reverse'] += not (u[1] or v[1])
            p['same_input'] += a['evidence']['original']==b['evidence']['original']
            p['both_saw'] += a['notification'] and b['notification']
            p['common_plan_available_before_read'] += max(a['times'][3],b['times'][3])<min(a['times'][7],b['times'][7])
            p['same_primary_code'] += a['primary'][0]==b['primary'][0]
            p['both_waiting'] += max(a['times'][2],b['times'][2])<min(a['times'][4],b['times'][4])
    result = dict(record_pin=digest,counts=counts,pairs=pairs,ns={k:times(v) for k,v in deltas.items()})
    out = HERE/'scores310.json'
    buf = (json.dumps(result,sort_keys=True,indent=2)+'\n').encode()
    if not out.exists():
        with out.open('xb') as f:
            f.write(buf)
    c.check(out.read_bytes().replace(b'\r\n',b'\n')==buf)
    print(pairs['all'],counts['total'])


if __name__=='__main__':
    main()
