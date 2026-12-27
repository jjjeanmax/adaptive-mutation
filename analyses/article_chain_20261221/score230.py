"""Verify sealed local timings, the previous-operation join and its controls."""
from base64 import b64decode
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

import live230 as live
import score229d as old
from score229 import HERE, a, check, c, t, prior, Q

LOCK = '9b42f0f6526d329c8360789c696ac4e16caa83432fa40398bbca26174eff5925'


def load():
    src = HERE/'records230.zb64'
    check(a.c.digest(src) == LOCK)
    doc = json.loads(zlib.decompress(b64decode(src.read_bytes().strip(), validate=True)))
    check(doc['pins'] == live.pins())
    check(doc['compressed'] == {str(n):len(zlib.compress(live.PAYLOAD[:n])) for n in live.SIZES})
    before = old.load()['records']
    expected = {k.rsplit('/',1)[0]+'/'+arm for k in before for arm in live.ARMS}
    check(set(doc['records']) == expected)
    for k, (rows, _, setup, tail, fast, single) in doc['records'].items():
        block, arm = k.rsplit('/',1)
        ref = before[block+('/control' if arm=='control' else '/boundary')]
        check([fast,single]==ref[4:])
        check(all(type(x) is int and x>=0 for x in (setup,tail)))
        for row, original in zip(rows, ref[0], strict=True):
            check(row[0]==original[0] and row[1]==row[2])
            for new, base in zip(row[1], original[1], strict=True):
                check(new==base or (arm=='transfer' and base[0]==49 and new==[16,base[1]]))
    return doc


def evidence(events):
    # Independent audit. Allow a join only in the prefix ending at this
    # group's direct registration. Later events cannot affect this result.
    extra, peers = defaultdict(list), defaultdict(list)
    for e in events:
        if e['session_binding_status']!='actual_server_request_session':
            continue
        if e['source'] in ('auth','flow'):
            extra[e['request_id']].append(e)
        if e['source']=='http' and e['target']=='peer':
            peers[e['request_id']].append(e)
    joined = set()
    for e in events:
        if e['source']!='http' or e['target']=='peer' or e['received_s']>=24:
            continue
        at = e['received_s']
        rows = [r for r in extra[e['request_id']] if r['received_s']<=at and
                all(e[k]==r[k] for k in ('server_session_before_id','server_session_after_id','target_scope_id'))]
        if len(rows)!=1 or rows[0]['source']!='flow':
            continue
        r = rows[0]
        dest = [h for h in peers[r['downstream_request_id']] if h['received_s']<=at]
        if len(dest)!=1:
            continue
        h = dest[0]
        if (h['received_s']<=r['received_s'] and h['method']==e['method']
                and h['bytes']==r['bytes'] and 200<=h['status']<300):
            joined.add(e['request_id'])
    return joined


def narrowed(mask, eligible):
    return 16 if eligible and mask==49 else mask


def conditions(rec, groups, confirmed):
    """Independently recover valid preceding groups, without the model."""
    raw = iter(live.f.m.incoming(rec))
    last = [None,None]
    for at, qs, _, lanes, receipts in groups:
        use = all(q.claim is not None and q.endpoint is not None for q in qs)
        save = last.copy()
        for q, lane, end in zip(qs,lanes,receipts,strict=True):
            tick, (req, _, (_,path), method), (_,status) = next(raw)
            check(tick==at and method==q.method and end[0]==q.request and end[1] in (None,status))
            trusted = (use and lanes.count(lane)==1 and q.claim==q.endpoint==live.JOBS[lane]
                       and method=='POST' and q.kind==4)
            previous = last[lane]
            ok = bool(trusted and previous and 0<at-previous[0]<=250000000)
            yield dict(transfer=ok and previous[1], subtype=ok and previous[2],
                       generic=ok, opposite=ok and not previous[2], absent=False)
            save[lane] = ((at, req in confirmed, path=='/relay')
                          if trusted and end[1] is not None and 200<=status<300 else None)
        last = save if use else [None,None]
    check(next(raw,None) is None)


def summarize(rows):
    result = []
    for q in Q:
        n, good, excluded = rows[q]
        result.append(dict(n=n, right=good, excluded=excluded,
                         missing=max(0,(4*n+4)//5-good),
                         excess=max(0,excluded-n//20)))
    return result


def compare(counts, base, updated, ref, ok):
    truth = 1<<ref[3]
    counts.update(n=1, changed=int(updated!=base), right=int(updated==truth),
                  new_correct=int(updated!=base and updated==truth),
                  new_exclusions=int(bool(base&truth) and not updated&truth),
                  excluded=int(not updated&truth))
    if ok is not None:
        counts.update(timely=int(updated==truth and ok),
                      gain_in_time=int(updated!=base and updated==truth and ok))


def score(root):
    doc = load()
    _, jobs = c.s.verified()
    stats = defaultdict(lambda:defaultdict(Counter))
    delays, runs, equal = defaultdict(list), defaultdict(list), {}
    audit = defaultdict(Counter)
    changes = defaultdict(list)
    for i,rec in enumerate(live.f.m.source(root)):
        refs = t.prior.reference(rec)
        pairs, first = t.prior.groups(refs)
        linked = evidence(rec['events'])
        for mode in t.frozen.MODES:
            key = f'{i}/{mode}'
            groups = list(live.original.batches(rec,i,mode,jobs['jobs'][key]))
            flags = list(conditions(rec,groups,linked))
            for repeat in range(2):
                for size in live.SIZES:
                    part = f'{key}/{repeat}/{size}'
                    ctl = doc['records'][part+'/control'][0]
                    all_outputs = {}
                    for arm in live.ARMS:
                        log, bins = doc['records'][part+'/'+arm][:2]
                        totals = Counter()
                        out = []
                        prefix = f'{mode}/{repeat}/{size}/{arm}'
                        for row, control, group in zip(log,ctl,groups,strict=True):
                            sizes,masks,used,ts = row
                            check(sizes==[group[3].count(x) for x in (0,1)])
                            ok = prior.timing(ts,control[3])[1]
                            for mask,lane in zip(masks,group[3],strict=True):
                                totals[lane,tuple(mask)] += doc['compressed'][str(size)]
                                out.append((mask,ok))
                                delays[prefix].append(ts[4])
                        check(bins==sorted([lane,*mask,m] for (lane,mask),m in totals.items()))
                        if arm=='control':
                            continue
                        predictions = [x for x,_ in out]
                        check(equal.setdefault((key,arm),predictions)==predictions)
                        all_outputs[arm] = out
                        for j,cut in enumerate(t.frozen.CUTS):
                            akey = prefix+'/'+cut
                            cell = stats[akey]
                            run = [Counter() for q in Q]
                            for pos,((ms,ok),ref) in enumerate(zip(out,refs,strict=True)):
                                y = ref[3]
                                mask = ms[j]
                                correct = mask==1<<y
                                excluded = not mask & (1<<y)
                                unit = dict(n=1, correct=int(correct), excluded=int(excluded),
                                            edge_excluded=int(excluded and ref[5]),
                                            common=int(correct and ok), ambiguous=int(mask.bit_count()>1))
                                run[y].update(unit)
                                cell[f'q{y}'].update(unit)
                                cell['all'].update(unit)
                                if pos in first:
                                    cell['first'].update(unit)
                                    cell[f'first_q{y}'].update(unit)
                            for y,l,h,_ in pairs:
                                check(refs[l][3]==0 and refs[h][3]==y)
                                both = out[l][0][j]==1 and out[h][0][j]==1<<y
                                cell['pairs'].update(n=1,correct=int(both),
                                    common=int(both and out[l][1] and out[h][1]))
                            runs[akey].append([[x['n'],x['common'],x['excluded']] for x in run])
                    delta = Counter()
                    for (left,_),(right,ok),ref,signals in zip(all_outputs['pace'],
                            all_outputs['transfer'], refs, flags, strict=True):
                        b, v = left[0],right[0]
                        check(v == narrowed(b,signals['transfer']))
                        compare(delta, b,v,ref,ok)
                        if repeat or size!=4096:
                            continue
                        for name,hit in signals.items():
                            x = narrowed(b,hit)
                            for subgroup in ('all','tied' if ref[5] else 'interior',f'q{ref[3]}'):
                                dest = audit[f'{mode}/{name}/{subgroup}']
                                compare(dest,b,x,ref,None)
                                dest.update(matches=int(hit), differs=int(x!=v))
                    changes[f'{mode}/{repeat}/{size}'].append(delta)
    check(len(stats)==32 and len(delays)==24)
    baseline = json.loads((HERE/'score229d.json').read_bytes())['stats']
    full_runs = {}
    for k,cell in stats.items():
        check(cell['all']['n']==6088 and cell['first']['n']==93 and cell['pairs']['n']==524)
        cell['passed'] = [q for q in Q if prior.prev.passed(cell[f'q{q}'],'common')]
        full = [rows for rows in runs[k] if all(n for n,_,_ in rows)]
        check(len(full)==4 and len(runs[k])==12)
        cell['full_pass'] = sum(all(5*r>=4*n and 20*e<=n for n,r,e in rows) for rows in full)
        if '/pace/' in k or k.endswith('/fixed'):
            for q in Q:
                for field in ('n','excluded','correct'):
                    check(cell[f'q{q}'][field]==baseline[k.replace('transfer','pace')][f'q{q}'][field])
        if k.endswith('transfer/common'):
            full_runs[k] = [summarize(row) for row in full]
    return dict(records=LOCK, previous=old.LOCK, script=a.c.digest(Path(__file__)),
                corporate=None, original_delivery=None, stats=stats, runs=runs,
                full_runs=full_runs, deltas=changes, controls=audit,
                choice_ns={k:prior.summary(v) for k,v in delays.items()})


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = score(Path(sys.argv[1]))
    print(c.verify_or_write(HERE/'score230.json',result,len(sys.argv)==3))
