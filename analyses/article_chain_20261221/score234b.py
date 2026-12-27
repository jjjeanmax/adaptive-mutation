"""Audit numeric worker records and frozen masks, offline, after collection."""
from base64 import b64decode
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys
import zlib

import live234b as h
from live234b import HERE,a,t,f,check,prev,verify_or_write,ARMS,MODES,SIZES,UNKNOWN
from score233 import passed, percentile2, GAP
from phase_request_independent_choice import needed

LOCK = 'da45366f40f3e501c71b17faa71e27ed87280602fbeb96423638961c30d779a7'
DEST = HERE/'score234b.json'


# The archived predictions predate stricter input validation. Only allow the
# exact capture or its reviewed validation patch. Still check the old digest
# in the archive and require every unrelated dependency to match exactly.
MODULE = 'phase_request_source_choice.py'
CAPTURE = '2b5291303d4ef52d654511d3b5639f4d63980e660c6896b5df2a4eed3f3ef538'
REVIEW = '98e6273741c058dbcf9fb9f2457b3ada2fab8c47c3c20a08e4d3d035b40a40f1'


def capture_pins():
    pins = h.pins()
    check(pins['added'][MODULE] in (CAPTURE, REVIEW))
    pins['added'][MODULE] = CAPTURE
    return pins


def load():
    check(a.c.digest(h.DEST)==LOCK)
    data = json.loads(zlib.decompress(b64decode(h.DEST.read_bytes().strip(),validate=True)))
    check(data['pins']==capture_pins() and tuple(data['columns'])==h.COLUMNS)
    check(data['original_delivery'] is data['corporate'] is None)
    check(len(data['records'])==384)
    return data['records']


def timeline(rec):
    # Rebuild the assignment from the *service* chain, not client scheduling.
    returned = {c['actual_response_binding']['request_id']: round(c['time_s']*1e9)
                for c in rec['clients']}
    live,seen = {},{}
    out = []
    last = -1
    for at,(token,before,_,_),(after,_) in f.m.incoming(rec):
        if last!=at:
            check(at>last)
            snapshot = live.copy()
            last = at
        known,source = snapshot.get(before,(-1,None))
        confirmed = known if known>=0 and returned[source]<at else -1
        owner,old = live.pop(before,(len(live),None))
        check(owner in (0,1) and after not in live and (known<0 or known==owner))
        live[after] = (owner,token if before!=after or old is None else old)
        check(token not in seen and at<=returned[token])
        seen[token] = True
        out.append((owner,confirmed,returned[token]-at))
    return out


def expected(mask,arm,bound,worker):
    x,y = mask[:2],mask[2:]
    if arm=='control':
        return UNKNOWN
    if y[0]==0:
        return x
    if arm=='accept':
        return y
    if bound<0:
        return x[0]|y[0],x[1]|y[1]
    return x if bound==worker else y


def validate(record,chain,candidates,size,arm):
    rows,bins = record
    counts = Counter()
    count = len(zlib.compress(h.z.BODY[:size]))
    for row,(owner,confirmed,_),base in zip(rows,chain,candidates,strict=True):
        check(all(type(x) is int for x in row))
        worker,k,alt,source,main,fixed,issued,read,choice,entered,use,end,n = row
        check(worker==owner and n==count and 0<=issued<=read<=choice<=entered<=use<=end)
        eligible = base[2]>0 and arm!='control'
        check(alt==int(eligible) and (not eligible or confirmed==owner))
        check(k==(-1 if arm=='control' else 1-owner if eligible else confirmed))
        check(source in (-1,worker) if arm=='origin' else source==-1)
        check((main,fixed)==expected(base,arm,source,worker))
        counts[worker,main,fixed] += n
    check(bins==sorted([*key,v] for key,v in counts.items()))
    return rows


def timely(r,b):
    return r[8]<min(r[10],b[10]) and r[11]<GAP


def delivered(r,b):
    return r[9]<min(r[10],b[10]) and r[11]<GAP


def grade(g,run,rows,control,refs,pairs,first,baseline,pos):
    timely_bits = []
    delivered_bits = []
    correct_bits = []
    for j,(row,ctl,ref,masks) in enumerate(zip(rows,control,refs,baseline,strict=True)):
        q = ref[3]
        bit = 1<<q
        x,y = masks[pos],row[4+pos]
        alt = masks[pos+2]
        right = y==bit
        fast,there = timely(row,ctl),delivered(row,ctl)
        ready = right and fast
        done = right and there
        timely_bits.append(ready)
        delivered_bits.append(done)
        correct_bits.append(right)
        unit = dict(n=1,correct=int(right),timely=int(ready),delivered=int(done),
                    excluded=int(not y&bit),ambiguous=int(y.bit_count()>1),
                    new_excluded=int(bool(x&bit) and not y&bit),
                    changed=int(x!=y),late=int(not fast),late_worker=int(not there),
                    late_own=int(row[8]>=row[10] or row[11]>=GAP),
                    marker=int(row[3]==row[0]))
        tags = ['all',f'q{q}']
        if j in first:
            tags.extend(('first',f'first_q{q}'))
        if alt:
            tags.append('alternative')
            if needed(x,alt):
                tags.append('need')
        for tag in tags:
            g[tag].update(unit)
        run[q].update(unit)
    for q,l,r,_ in pairs:
        for tag in ('pair',f'pair_q{q}'):
            g[tag].update(n=1,correct=int(correct_bits[l] and correct_bits[r]),
                          timely=int(timely_bits[l] and timely_bits[r]),
                          delivered=int(delivered_bits[l] and delivered_bits[r]))


def eligible(group,field):
    return [i for i,r in enumerate(group) if passed(r['n'],r[field],r['excluded'])]


def score(root):
    data = load()
    base = prev.load()
    summary = json.loads(prev.DEST.read_bytes())
    check(summary['records']==prev.LOCK and summary['script']==a.c.digest(HERE/'score233c.py'))
    stats = defaultdict(lambda:defaultdict(Counter))
    runs = defaultdict(list)
    times = defaultdict(lambda:defaultdict(list))
    links = Counter()
    stability = defaultdict(Counter)
    for i,rec in enumerate(f.m.source(root)):
        refs = t.prior.reference(rec)
        pairs,first = t.prior.groups(refs)
        chain = timeline(rec)
        for lane,confirmed,elapsed in chain:
            links.update(n=1,prior=int(elapsed<0),same=int(elapsed==0),later=int(elapsed>0),
                         confirmed=int(confirmed>=0))
            links[f'worker_{lane}'] += 1
        for mode in MODES:
            previous = prev.cap.decode(base.pop(f'{i}/{mode}'))
            for size in SIZES:
                compare = {}
                for repeat in range(2):
                    for arm in ARMS:
                        k = f'{mode}/{size}/{repeat}/{arm}'
                        request = f'{i}/{mode}/{repeat}/{size}/{arm}'
                        rows = validate(data.pop(request),chain,previous,size,arm)
                        if arm=='control':
                            control = rows
                            continue
                        for r,b in zip(rows,control,strict=True):
                            for name,dt in zip(('issued','received','choice','worker','use','end',
                                               'control_use','registration_to_match'),
                                               (*r[6:12],b[10],r[7]-r[6]),strict=True):
                                times[k][name].append(dt)
                        if not repeat:
                            compare[arm] = rows,control
                        else:
                            prior,ctl = compare[arm]
                            for x,y,b,d in zip(prior,rows,ctl,control,strict=True):
                                stability[f'{mode}/{size}/{arm}'].update(n=1,changed=int(x[4:6]!=y[4:6]),
                                    time=int(timely(x,b)!=timely(y,d)),delivery=int(delivered(x,b)!=delivered(y,d)))
                        for idx,cut in enumerate(('main','fixed')):
                            name = k+'/'+cut
                            run = [Counter() for q in range(6)]
                            grade(stats[name],run,rows,control,refs,pairs,first,previous,idx)
                            runs[name].append(run)
    check(not base and not data and links['n']==6088 and links['confirmed']==5928)
    for k,g in stats.items():
        check([g[key]['n'] for key in ('all','first','pair','alternative')]==[6088,93,524,2744])
        mode,size,repeat,arm,cut = k.split('/')
        if cut=='main':
            check(g['need']['n']==(2426 if mode=='clean' else 2410))
        old = summary['stats'][f'{mode}/{cut}']['all']
        if arm in ('accept','missing'):
            prefix = 'wrong_key_' if arm=='accept' else 'union_'
            for field in ('correct','excluded'):
                check(g['all'][field]==old[prefix+field])
        full = [run for run in runs[k] if all(r['n'] for r in run)]
        check(len(full)==4)
        for field in ('correct','timely','delivered'):
            g['passed_'+field] = eligible([g[f'q{q}'] for q in range(6)],field)
            g['runs_'+field] = sum(len(eligible(run,field))==6 for run in full)
    latency = {k:{name:[percentile2(v,50),percentile2(v,95)] for name,v in record.items()}
               for k,record in times.items()}
    return dict(records=LOCK,script=a.c.digest(Path(__file__)),stats=stats,runs=runs,
                doubled_median_p95_ns=latency,links=links,repeat=stability,
                original_delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
