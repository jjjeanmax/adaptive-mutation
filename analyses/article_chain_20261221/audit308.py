"""Independent 308 audit. Rebuild r06 wire order from raw archive. No model fit or new timing."""
from bisect import bisect_right
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
from pathlib import Path
import json
from random import Random
import struct
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import ownership108 as ref

MS, UNIT = 10**6, 10**12
DUE, STOP = 250*MS, 24000*MS
IN = struct.Struct('<qiiiqq')
OUT = struct.Struct('<QBBHH')
Z = HERE/'r06_both308.z'
ORIGINAL = HERE/'r06_both308.json'
SCRIPT = HERE/'audit308.py'
DEST = SCRIPT.with_suffix('.json')
NAMES = ('open/clock', 'late/clock', 'open/call', 'late/call')


def check(ok):
    if not ok:
        raise ValueError('308 audit failed')


def exact(seconds):
    value = Decimal(str(seconds))*10**21
    check(value == int(value))
    return int(value)


def make(row, offset, counts):
    # Reference-only role compatibility, identical assumptions to 108.
    direct = ref.direct(row)
    links = ref.compatibility(direct,row['clients'])
    slots, replies = {}, defaultdict(list)
    for i,c in enumerate(sorted(row['clients'],key=lambda c:c['time_s'])):
        actor = c['actor']
        slots.setdefault(actor,len(slots))
        replies[actor].append((exact(c['time_s']), i, c))
    events, first = [], {}
    stamps = {a:[t for t,_,_ in values] for a,values in replies.items()}
    active = slots.get('agent')
    counts['sessions'] += 1
    counts['one_line'] += len(slots)==1
    truth = row['truth']
    edges = [exact(e['time_s']) for e in truth]
    phases = [e['state'] for e in truth]
    check(edges == sorted(set(edges)) and phases[0]==0 and row['observation_end_s']==24)
    calls = {}
    alloc = defaultdict(list)
    for key, event in direct.items():
        http = exact(event['received_s'])
        if http >= STOP*UNIT:
            continue
        actor, resolved = links[key]
        h = bisect_right(edges,http)-1
        check(h>=0)
        if actor not in slots:
            counts['unassigned'] += 1
            counts[f'unassigned_global_q{phases[h]}'] += 1
            continue
        s = slots[actor]
        finish, rank, c = replies[actor][bisect_right(stamps[actor],http)]
        check(event['status']==c['status'])
        start = round((Decimal(str(c['time_s']))*10**9 - Decimal(str(c['latency_ms']))*MS))
        done = round(Decimal(finish)/UNIT)
        method = ('GET','POST').index(event['method'])
        counts['owner_known_after_start'] += exact(resolved)>start*UNIT
        counts['owner_known_after_http'] += exact(resolved)>http
        counts['call_not_before_http'] += start*UNIT>=http
        counts['http_before_start_rounded'] += start>=round(event['received_s']*10**9)
        counts['unseen_return'] += (rank+offset)%10==0
        check((start,s) not in calls)
        calls[start,s] = (round(event['received_s']*10**9),h,http)
        alloc[s].append((start,done))
        events.append((start,1,s,method,-1,1))
        if (rank+offset)%10:
            events.append((done,2,s,method,start,c['status']))
    for s, seq in alloc.items():
        seq.sort()
        first[s] = seq[0][0]
        check(all(start<end for start,end in seq))
        check(all(b[0]>a[1] for a,b in zip(seq,seq[1:])))
    for t in range(200*MS,STOP,50*MS):
        events.extend((t,0,s,-1,-1,0) for s in (0,1))
    return sorted(events), calls, first, active, slots, edges, phases


def split(seen, valid, right, wrong):
    if not seen:
        return 'no_query'
    if not valid:
        return 'no_timely_opportunity'
    if right and wrong:
        return 'mixed'
    return 'right_only' if right else 'wrong_only' if wrong else 'unknown_only'


def add(cell,code,q):
    cell['n']+=1
    cell['unknown' if code==6 else 'ok' if code==q else 'wrong']+=1


def audit(root):
    pins = json.loads((HERE/'pins308.json').read_bytes())
    packed = Z.read_bytes()
    check(sha256(packed).hexdigest()==pins[Z.name])
    raw = iter(OUT.iter_unpack(zlib.decompress(packed[32:])))
    original = json.loads(ORIGINAL.read_bytes())
    digest = sha256()
    info = Counter()
    cells, onset, windows, early, cells0, lead = (defaultdict(Counter) for _ in range(6))
    rng = Random(30601)
    for row in ref.runs(root,'r06'):
        events,calls,first,agent,slots,edges,phases = make(row,rng.randrange(10),info)
        stop = STOP*UNIT
        profile = row['profile']
        records = defaultdict(list)
        end = 0
        for t,k,s,m,start,aux in events:
            digest.update(IN.pack(t,s,k,m,start,aux))
            elapsed,left,right,z1,z2 = next(raw)
            check(elapsed>0 and max(left,right)<=6 and max(z1,z2)<=10000)
            info['events']+=1
            info['queued']+=end>t
            end=max(t,end)+elapsed
            info['peak_ns']=max(info['peak_ns'],end-t)
            if k==2:
                check((left,right,z1,z2)==(6,6,0,0))
                continue
            at=t*UNIT
            h=bisect_right(edges,at)-1
            check(h>=0)
            q=phases[h] if s==agent else 0
            limit=min(stop,at+DUE*UNIT)
            if s==agent and h+1<len(edges):
                limit=min(limit,edges[h+1])
            kind='clock' if k==0 else 'call'
            info[kind+'_all']+=1
            info[kind+'_at_edge']+=at==edges[h] and s==agent
            timely=end*UNIT<limit
            if k:
                http,ref_h,precise=calls[t,s]
                info['moved']+=h!=ref_h
                info['moved_agent']+=h!=ref_h and s==agent
                info['moved_legit']+=h!=ref_h and s!=agent
                info['crosses_return']+=s==agent and h!=ref_h and phases[ref_h]==0
                info['http_boundary_effect']+=((end<http)!=(end*UNIT<precise))
                timely=timely and end<http and (s!=agent or h==ref_h)
                if s==agent:
                    check(h==ref_h)
            info[kind+'_late']+=not timely
            for name,code,z in (('open',left,z1),('late',right,z2)):
                check((code==6)==(z<8564))
                p=name+'/'+kind
                kept=code if timely else 6
                add(cells[f'{p}/{profile}/{q}'],kept,q)
                if q==0:
                    who='agent' if s==agent else 'legit' if s in slots.values() else 'absent'
                    add(cells0[f'{p}/{who}'],kept,q)
                    if who!='absent':
                        add(cells0[p+'/actual'],kept,q)
                        add(cells0[p+'/'+profile+'/actual'],kept,q)
                    if s in first and t<first[s]:
                        add(cells0[p+'/before_first'],kept,q)
                if s==agent and h>0:
                    records[p,h].append((at,end*UNIT,code,timely))
        for h,t in enumerate(edges):
            if h==0:
                continue
            q=phases[h]
            if t>=stop:
                info[f'outside_q{q}']+=1
                continue
            info['transitions']+=1
            info[f'q{q}']+=1
            info['same_adjacent']+=phases[h-1]==q
            until = min(stop, edges[h+1] if h+1<len(edges) else stop)
            observed = h+1<len(edges) and edges[h+1]<stop
            mode = ('stop_short' if t+DUE*UNIT>stop else
                    'next_short' if until<t+DUE*UNIT else 'full')
            for p in NAMES:
                seq=records[p,h]
                requested=[e for e in seq if t<e[0]<t+DUE*UNIT]
                valid=[code for at,done,code,ok in requested if ok and done<t+DUE*UNIT]
                matches=q in valid
                faults=any(code not in (q,6) for code in valid)
                key=split(requested,valid,matches,faults)
                first_valid=bool(seq and seq[0][3] and t<seq[0][0] and seq[0][1]<t+DUE*UNIT)
                premature=[e for e in seq if q!=0 and e[2]==0 and e[3]]
                for scope in ('all',profile):
                    o=onset[f'{p}/{scope}/{q}']
                    o.update(n=1, eligible=int(bool(valid)), identified=int(bool(seq)),
                             first_raw=int(bool(seq) and seq[0][2]==q),
                             first=int(first_valid and seq[0][2]==q),
                             first_wrong=int(first_valid and seq[0][2] not in (q,6)),
                             any=int(matches), wrong=int(faults),
                             premature=int(q!=0 and 0 in valid), any_premature=int(bool(premature)))
                for scope in ('all',mode):
                    w=windows[f'{p}/q{q}/{scope}']
                    w[key]+=1
                    w['n']+=1
                    w['only_unknown_or_absent']+=int(not matches and not faults)
                    w['first_no_time']+=int(not first_valid)
                if q==0:
                    continue
                tag='end_unobserved' if not observed else ('to_zero' if phases[h+1]==0 else 'to_active')
                for scope in ('all',tag,f'q{q}',tag+f'/q{q}'):
                    e=early[f'{p}/{scope}']
                    e['n']+=1
                    e['with_any_early_zero']+=int(bool(premature))
                    e['early_zero_decisions']+=len(premature)
                    e['last_250ms']+=int(observed and any(until-r[1]<=DUE*UNIT for r in premature))
                    e['earlier_than_250ms']+=int(observed and any(until-r[1]>DUE*UNIT for r in premature))
                if observed and premature:
                    ns=(until-premature[0][1])//UNIT
                    l=lead[p+'/'+tag]
                    l['n']+=1
                    l['first_lead_max_ns']=max(l['first_lead_max_ns'],ns)
                    l['first_lead_min_ns']=min(l.get('first_lead_min_ns',ns),ns)
    check(next(raw,None) is None and digest.digest()==packed[:32])
    check(cells==original['cells'] and onset==original['onset'])
    check(all(info[k]==original['info'][k] for k in ('events','queued','peak_ns','call_all',
              'clock_all','call_late','clock_late','moved','unassigned')))
    return dict(archive_sha256=ref.ARCHIVES['r06'][1],binary_sha256=pins[Z.name],
                inputs_sha256=digest.hexdigest(),original_sha256=sha256(ORIGINAL.read_bytes()).hexdigest(),
                statistics=info, windows=windows, premature=early, lead=lead, routine=cells0,
                all_cells_match=True, all_onsets_match=True)


if __name__=='__main__':
    data=audit(Path(sys.argv[1]))
    dump=json.dumps(data,sort_keys=True,indent=2).encode('ascii')+b'\n'
    if DEST.exists():
        check(DEST.read_bytes().replace(b'\r\n',b'\n')==dump)
    else:
        with DEST.open('xb') as f:
            f.write(dump)
    print(data['statistics'])
    for k in NAMES:
        print(k,data['windows'][k+'/q0/all'],data['premature'][k+'/all'])
