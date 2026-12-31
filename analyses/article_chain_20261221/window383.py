"""PLAN383B. Historical timestamp budgets. No timers, raw outputs or network."""
from bisect import bisect_right
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture383 import (a, Cursor, Decision, digest, MS, model, ref, replay, require,
                        Stream, verify_or_write)
from transitions369 import selected, originals

RESERVES = (0,1,10,50)


def metrics(mask, assigned, lane, q):
    return dict(correct=mask==1<<q, joint=mask==1<<q and assigned==lane,
                excluded=not mask & (1<<q), linked=assigned==lane)


def grade(raw, rec, out, params, totals):
    calls, unknown = {}, set()
    events = ref.direct(raw)
    links = ref.compatibility(events,raw['clients'])
    stamps = [v['time_s'] for v in raw['truth']]
    require(stamps==sorted(set(stamps)))
    horizon = raw['observation_end_s']
    history = [Stream(*params),Stream(*params)]
    pos = [0,0]
    last = [None,None]
    covered = []
    for i, (plain, repeat, new) in out.items():
        e = events[i]
        actor, _ = links[i]
        t = e['received_s']
        j = bisect_right(stamps,t)-1
        require(j>=0 and t<horizon)
        if actor not in ref.ACTORS:
            unknown.add(j)
            continue
        lane = ref.ACTORS.index(actor)
        q = raw['truth'][j]['state'] if lane else 0
        data = [e['target'],e['method'],None,e['path'],e['status'],actor,q,t]
        covered.append(data)
        old = history[lane].issue(pos[lane],*a.request(a.operation(data)))
        history[lane].finish(e['status'])
        pos[lane] += 1
        c = new.cursors[lane]
        require(new.masks[lane])
        rows = {
            'compact': Decision(old,lane),
            'raw': Decision(plain.masks[lane],lane),
            'repeat': Decision(repeat.masks[lane],lane),
            'known': Decision(new.masks[lane],lane),
            'number': new.choose(Cursor(c.count,None),complete=True),
            'clock': new.envelope(lane,MS),
            'absent': new.choose(None,complete=True),
        }
        scored = {k:metrics(*v,lane,q) for k,v in rows.items()}
        for k,v in rows.items():
            require(v.lane is None or v.lane==lane)
        require(not (rows['clock'].phases & ~rows['absent'].phases))
        tags = ['all','all_q'+str(q)]
        if last[lane] is not None and last[lane]!=q:
            tags.extend(('transition','to_q'+str(q)))
        if lane:
            calls.setdefault(j,(t,j in unknown,scored))
        else:
            tags.append('legit')
        last[lane] = q
        for tag in tags:
            for k, values in scored.items():
                totals[tag][k].update(n=1, **values)
    require(covered==[x[:2]+[None]+x[3:] for x in rec['rows']])
    require(len(out)-len(covered)==rec['miss'])
    for j,start in enumerate(stamps):
        if j==0 or start>=horizon:
            continue
        q = raw['truth'][j]['state']
        edge = min(horizon, start+0.25, stamps[j+1] if j+1<len(stamps) else horizon)
        for tag in ('actual','actual_q'+str(q)):
            for k in ('compact','raw','repeat','known','number','clock','absent'):
                dst = totals[tag][k]
                dst['n'] += 1
                if j not in calls:
                    dst['no_bound'] += 1
                    continue
                t, prior, scores = calls[j]
                dst.update(scores[k])
                dst['prior_unknown'] += prior
                for r in RESERVES:
                    ok = t+r/1000 < edge
                    dst['window_'+str(r)] += ok
                    dst['joint_'+str(r)] += ok and scores[k]['joint']
                    dst['clean_'+str(r)] += ok and scores[k]['joint'] and not prior
                    dst['phase_'+str(r)] += ok and scores[k]['correct']


def main():
    require(sys.argv[1:] in (['--seal'],['--score']))
    scoring = sys.argv[1:]==['--score']
    if scoring:
        pin = json.loads((HERE/'seal383b.json').read_bytes())
    totals = defaultdict(lambda:defaultdict(Counter))
    chosen = {v['id']:v for v in selected()}
    params = model()
    blocks = []
    for key, raw in originals(chosen):
        pred = replay(raw,params)
        blocks.append(digest(pred))
        if scoring:
            require(blocks[-1]==pin['blocks'][len(blocks)-1])
            grade(raw,chosen[key],pred,params,totals)
    require(len(blocks)==24)
    seal = dict(blocks=blocks, conditional=digest(blocks))
    if not scoring:
        verify_or_write('seal383b.json',seal)
        return
    require(pin==seal)
    reference = json.loads((HERE/'transitions369.json').read_bytes())
    require(totals['all']['clock']['n']==reference['attribution']['retained'])
    require(totals['legit']['clock']['n']==reference['attribution']['routine'])
    require(totals['actual']['clock']['n']==285)
    for i in range(6):
        base = reference['intervals'][str(i)]
        actual = totals['actual_q'+str(i)]['clock']
        require(actual['n']==base['n'] and actual['window_0']==base['early_bound'])
        require(actual['n']-actual['no_bound']==base['any_bound'])
        require(totals['to_q'+str(i)]['clock']['n']==reference['changes'][str(i)])
    result = dict(conditional=seal['conditional'],groups={k:dict(v) for k,v in totals.items()})
    verify_or_write('results383b.json',result)
    print(totals['actual']['clock'])


if __name__ == '__main__':
    main()
