"""Audit independent deadlines, expiration and correct phase at use for 245."""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

import live245 as h
import score244 as s
from score244 import g, r, v
from score243f import passes, median2, counts
from live245 import HERE, check, MODES, SIZES, UNKNOWN, digest, GAP

OUT = HERE/'score245.json'
INDEX = HERE/'records245.sha256'


def load():
    seal = INDEX.read_text(encoding='ascii').strip()
    check(len(seal)==64 and digest(h.OUT)==seal)
    data = json.loads(zlib.decompress(b64decode(h.OUT.read_bytes().strip(),validate=True)))
    check(data['pins']==h.pins() and len(data['records'])==768)
    check(data['original_delivery'] is data['corporate'] is None)
    return data


def local(run,arm,repeat,size,batches,expected,times):
    log,bins = run
    width = len(zlib.compress(h.h.prev.b.z.BODY[:size]))
    totals = Counter()
    flat = []
    observed = arm=='at_entry'
    for (header,group),(events,owners,_) in zip(log,batches,strict=True):
        sample,issued,barrier,closed = header
        check(all(type(x) is int for x in header) and len(group)==len(owners)>0)
        check((0<=sample<=issued) if observed else (sample==issued==-1))
        times['closed'].append(closed)
        if observed:
            times['sample'].append(sample)
            times['issued'].append(issued)
        prev = max(0,issued)
        for entry in (reversed(group) if repeat else group):
            check(all(type(x) is int for x in entry) and len(entry)==14)
            check(prev<=entry[5]<=entry[6]<=entry[9]<=entry[10])
            prev = entry[10]
        check(prev<=barrier<=closed)
        d = v.Head(0,0,0,0,sample,issued,issued,issued,0)
        cut = events[-1]['at']
        for j,item in enumerate(group):
            owner,left,right,source,life,begin,ready,at,tested,used,done,a,b,length = item
            check(owner==owners[j] and length==width)
            if observed:
                request = events[-1]['calls'][j]
                docs = [x for x in events[:-1] if x['token']==request['token']]
                check({x['op'] for x in docs} in ({'work','bind'},{'work','bind','accept'}))
                expected_until = min([request['available']+GAP,10**12]+
                                     [min(x['until'],x['issued']+GAP) for x in docs])
                check(life==expected_until-cut and 0<life<=GAP)
                check((left,right)==expected[len(flat)] and source==owner)
                check(ready<=at<=tested<=used)
                check((a,b)==((left,right) if 0<at<=used<life else UNKNOWN))
            else:
                check(source==at==tested==-1 and life==0 and (left,right)==(a,b)==UNKNOWN)
            totals[j,(a,b)] += length
            x = v.Row(owner,source,left,right,begin,-1,at,ready,tested,issued,
                      used,done,int(observed),a,b,length)
            flat.append((d,x,len(group),len(group)-1-j if repeat else j))
    check(len(flat)==len(expected) and sorted([j,*p,v] for (j,p),v in totals.items())==bins)
    return flat


def summarize(arms,refs,pairs,heads,following,pause,times):
    controls = [arms[k] for k in h.REMOTE[:4]]
    all_six = controls+[arms[k] for k in h.LOCAL[:2]]
    result = {}
    for arm in ('direct','at_entry'):
        flat = arms[arm]
        c = times[arm]
        base = counts(flat,controls,refs,pairs,heads,following,pause,defaultdict(list))
        full = counts(flat,all_six,refs,pairs,heads,following,pause,c)
        counters = Counter()
        verified = [Counter() for _ in range(6)]
        for j,((d,x,n,pos),ref) in enumerate(zip(flat,refs,strict=True)):
            bit = 1<<ref[3]
            cutoff = min(a[j][1].used for a in all_six)
            local_plain = arms['local/plain'][j][1]
            c['to_use'].append(x.used)
            c['deadline'].append(cutoff)
            c['start_cost'].append(x.begin-local_plain.begin)
            c['added_time'].append(x.used-local_plain.used)
            success = bool(x.hit and x.main==bit and x.selected<x.used and x.done<GAP)
            timely = success and x.selected<cutoff
            recheck = x.probe2 if arm=='at_entry' else x.selected
            counters.update(n=1, strict=int(timely),
                            before_control=int(success and x.done<cutoff),
                            delayed=int(x.used>local_plain.used),
                            expires=int(x.done>=GAP),
                            first_in_group=int(timely and pos==0),
                            single=int(timely and n==1))
            valid = success and 0<=recheck<x.used
            verified[ref[3]].update(n=1,strict=int(valid and recheck<cutoff),
                                   excluded=int(not x.sent_main & bit),
                                   used_excluded=int(not x.main & bit),
                                   complete=int(valid and x.done<cutoff))
            if arm=='at_entry':
                counters['rechecked_in_time'] += int(success and recheck<min(x.used,cutoff))
                counters['recheck_equal_use'] += int(recheck==x.used)
                counters['strictly_verified'] += int(timely and recheck<x.used)
        check(counters['strict']==full['stats']['total']['strict']<=base['stats']['total']['strict'])
        result[arm] = dict(four=base,six=full,diagnostic=counters,
                           verified=dict(phases=verified,passed=passes(verified)))
    return result


def pooled(runs,clock):
    out = dict(median2_ns={k:median2(vals) for k,vals in clock.items()})
    out['diagnostic'] = sum((run['diagnostic'] for run in runs),Counter())
    verified = [sum(x,Counter()) for x in zip(*(run['verified']['phases'] for run in runs),strict=True)]
    out['verified'] = dict(phases=verified,passed=passes(verified),
                           full_passed=sum(run['verified']['passed'] for run in runs))
    for method in ('four','six'):
        a = [run[method] for run in runs]
        full = [i for i,z in enumerate(a) if all(p['n'] for p in z['phases'])]
        check(len(a)==12 and full==[4,5,10,11])
        phases = [sum(x,Counter()) for x in zip(*(z['phases'] for z in a),strict=True)]
        stats = defaultdict(Counter)
        for z in a:
            for k,v in z['stats'].items():
                stats[k].update(v)
        check(stats['total']['n']==6088 and stats['pairs']['n']==524 and
              stats['changes']['n']==108 and stats['following']['n']==14)
        check(sum(p['strict'] for p in phases)==stats['total']['strict'])
        out[method] = dict(phases=phases,stats=stats,passed=passes(phases),
                           full_passed=sum(a[i]['passed'] for i in full))
    return out


def audit(root):
    data = load()
    records = data.pop('records')
    r.old.edge.order.provenance(root)
    saved = r.previous.load()
    prior = json.loads(s.OUT.read_bytes())
    check(digest(s.OUT)=='f0e3ff1a883bcfebc4c634dc2880ccb768868879904bc2363b79797f44eac83a')
    serial = 0
    runs = defaultdict(list)
    clocks = defaultdict(lambda:defaultdict(list))
    for i,rec in enumerate(h.h.old.h.f.m.source(root)):
        refs = r.old.reference(rec)
        pairs,_ = r.old.groups(refs)
        for mode in MODES:
            _,batches = h.h.inputs(rec,i,mode)
            groups = [len(t[1]) for t in batches]
            owners = [(who,) for t in batches for who in t[1]]
            raw,tags = map(h.h.old.unpack,saved['records'][f'{mode}/control/{i}'])
            rows = r.old.decode(raw)
            check(len(tags)==len(rows)==len(refs))
            check(all(x[3]==who+1 for x,(who,) in zip(rows,owners,strict=True)))
            expected = [x[:2] for x in rows]
            stamp = sha256(bytes(b for x in rows for b in (x[0],x[1],x[3]))).hexdigest()
            check(prior['meta']['verified'][f'{mode}/control/{i}']==[len(rows),0,stamp])
            pause = {j for j,t in enumerate(tags) if h.h.old.TAGS[t] in r.PAUSE}
            _,heads,following = r.transition_sets(rec,refs,pause)
            for repeat in range(2):
                for size in (SIZES[::-1] if repeat else SIZES):
                    prefix = f'{mode}/{size}/{repeat}/'
                    arms = {}
                    times = {a:clocks[prefix+a] for a in ('at_entry','direct')}
                    for arm in h.sequence(i,mode,repeat):
                        packet = records.pop(f'{i}/{mode}/{repeat}/{size}/{arm}')
                        c = times.get(arm,defaultdict(list))
                        if arm in h.LOCAL:
                            flat = local(packet,arm,repeat,size,batches,expected,c)
                        else:
                            run,finish = packet
                            if arm=='direct':
                                serial,flat = g.grouped(run,repeat,size,groups,owners,expected,serial)
                            else:
                                serial,flat = v.validate(run,arm.split('/')[1],repeat,size,
                                                         groups,owners,expected,serial)
                            s.account(run,finish,c)
                        arms[arm] = flat
                    result = summarize(arms,refs,pairs,heads,following,pause,times)
                    for arm,x in result.items():
                        runs[prefix+arm].append(x)
    check(not records and len(runs)==16 and serial==204800)
    totals = {k:pooled(vs,clocks[k]) for k,vs in runs.items()}
    for k,t in totals.items():
        check(len(clocks[k]['closed'])==5120)
        for q,p in enumerate(t['six']['phases']):
            previous = prior['totals'][k.rsplit('/',1)[0]+'/direct']['phases'][q]
            check(all(p[field]==previous[field] for field in ('n','excluded','correct')))
    return dict(records=digest(h.OUT),program=digest(Path(__file__)),meta=data,
                totals=totals,runs=runs)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(r.verify_or_write(OUT,audit(Path(sys.argv[1])),len(sys.argv)==3))
