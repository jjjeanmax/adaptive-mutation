"""Grading after recording the seal, never from dispatch-side phase labels."""
from collections import Counter, defaultdict
from capture438 import METHODS, MODES, CELLS, CASES, M, SOURCE, COPY, require, records

LIMIT = 250_000_000
ORIGINS = ('history_sent','history_arrived','initial_sent','initial_received',
           'effective_sent','effective_received','request_sent','accepted')


def compare(group,cell,case,q,original_q):
    # Times measured against causally corresponding events in *each* control.
    a,b = (x[0] for x in group[:2])
    require(len(a)==len(b)==len(ORIGINS))
    base = tuple(min(x,y) for x,y in zip(a,b))
    source = bool(cell%2)
    target = SOURCE if source else COPY
    initial,first_mask,early,before,pre_edit = group[3][5]
    require((initial==COPY)==(first_mask is None))
    require((initial!=target)==(case in (2,3)))
    require(early[0]>=0 and len(early)==4)
    first_strict = before and early[0]<=LIMIT and all(t<d for t,d in zip(early,base[:4]))
    same_binding = case==0
    check_version = SOURCE if cell>=2 else COPY
    def faster(x,y):
        return all(i<j for i,j in zip(x,y))
    route = dict(n=1,source=source,copy=not source,version_correct=check_version==target,
                 first_correct=initial==target,ack_correct=group[3][4] is not None
                 if source else group[3][4] is None,
                 invalidated=not same_binding,preview_before_edit=case!=0 and pre_edit,
                 first_source=initial==SOURCE,first_exact=first_mask==1<<original_q,
                 first_excluded=initial==SOURCE and not (first_mask & (1<<original_q)),
                 first_hit_before_edit=case!=0 and pre_edit and first_mask==1<<original_q,
                 preview_time=first_strict,preview_valid_time=first_strict and same_binding,
                 a_first=faster(a,b),b_first=faster(b,a),tie=a==b)
    reports = []
    for durations,lead,ack,elapsed,mask,_ in group[2:]:
        require(len(durations)==len(base) and 0<=ack<=durations[-1])
        require(durations[0]+lead<=elapsed and durations[0]<=elapsed)
        require((mask is not None)==source)
        if source:
            require(type(mask) is int and 0<mask<64)
        hit = mask==1<<q
        final = durations[-1]-ack
        gaps = [d-t for t,d in zip(durations,base)]
        local = lead>0 and durations[0]<=LIMIT
        slack = min(*gaps,lead)
        strict = local and slack>0
        ceiling = slack+final>0 and durations[0]-final<=LIMIT
        require(not strict or ceiling)
        reports.append(dict(n=1,correct=hit,excluded=source and not (mask & (1<<q)),
                       ambiguous=source and mask.bit_count()>1,local=local and hit,
                       strict=strict and hit,strict_path=strict,ceiling=ceiling,
                       ceiling_hit=hit and ceiling,local_path=local,
                       before_read=lead>0,at_read=lead==0,ack_tie=lead+final==0,
                       ack_before_read=lead+final>0,tied_control=0 in gaps,
                       room50=hit and strict and slack>50_000,
                       early_match=first_mask==1<<q,
                       early_valid=first_mask==1<<q and same_binding and first_strict,
                       stale_match=not same_binding and first_mask==1<<q,
                       **{'before_'+name:g>0 for name,g in zip(ORIGINS,gaps)}))
    require(group[2][4]==group[3][4])
    return route,reports


def quantiles(xs):
    xs = sorted(xs)
    return [xs[(len(xs)*p-1)//100] for p in (5,50,95,99)]


def score(rows):
    results = {}
    for k,mode in enumerate(MODES):
        slots = {m:dict(calls=defaultdict(Counter),pairs=defaultdict(Counter),
                        copy=defaultdict(Counter)) for m in METHODS[2:]}
        paths = defaultdict(Counter)
        pairs = defaultdict(Counter)
        times = {m:defaultdict(list) for m in METHODS}
        for (name,key,block),(ref,token,truth) in zip(rows,records(True),strict=True):
            require((name,key)==(ref,token))
            for i,j,case,sides in block:
                labels = (truth[0][i],truth[1][j])
                tags = ('all',CASES[case],name,'different' if labels[0]!=labels[1] else 'same_phase')
                for c,cell in enumerate(CELLS):
                    both = []
                    for target,(q,side) in enumerate(zip(labels,sides,strict=True)):
                        group = side[k][c]
                        original_q = labels[1-target] if case in (1,3) else q
                        route,reports = compare(group,c,case,q,original_q)
                        both.append(reports)
                        for tag in (*tags,cell):
                            paths[tag].update(route)
                        for method,item in zip(METHODS,group,strict=True):
                            durations,lead,ack,elapsed,mask,preview = item
                            t = times[method]
                            t['elapsed'].append(elapsed)
                            t['read'].append(durations[0]+lead)
                            t['ack_to_read'].append(durations[-1]+lead-ack)
                            if method in METHODS[2:]:
                                t['ack_to_answer'].append(durations[-1]-ack)
                                t['answer_to_read'].append(lead)
                                t['min_control_lead'].append(min(min(x,y)-z for x,y,z in
                                    zip(group[0][0],group[1][0],durations)))
                        for method,r in zip(METHODS[2:],reports,strict=True):
                            if c%2:
                                for tag in (*tags,cell,'q'+str(q)):
                                    slots[method]['calls'][tag].update(r)
                            else:
                                for tag in ('all',cell,CASES[case]):
                                    slots[method]['copy'][tag].update({f:r[f] for f in
                                      ('n','strict_path','local_path','ceiling','before_read')})
                    if not c%2:
                        continue
                    good = []
                    for index,method in enumerate(METHODS[2:]):
                        x,y = both[0][index],both[1][index]
                        pair = {f:x[f] and y[f] for f in ('n','correct','local','strict',
                                                        'room50','ceiling','ceiling_hit')}
                        pair['excluded'] = x['excluded'] or y['excluded']
                        good.append(pair['strict'])
                        for tag in (*tags,cell):
                            slots[method]['pairs'][tag].update(pair)
                    for tag in (*tags,cell):
                        pairs[tag].update(dict(n=1,win=good[1] and not good[0],
                                            loss=good[0] and not good[1],
                                            both=all(good),neither=not any(good)))
        require(paths['all']['n']==M*8)
        timing = {m:{name:quantiles(v) for name,v in units.items()} for m,units in times.items()}
        results[mode] = dict(**slots,paths=paths,paired=pairs,timing_ns=timing)
    return dict(results=results,origins=ORIGINS,percentiles=[5,50,95,99])
