"""Diagnose preparation, inactivity, incomplete streams and timestamp ties.

Archive analysis only. No clients or network calls. Predictions for a lookup
are produced before using its outcome. Labels stay outside the new rule.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture337e as last
import capture335 as old
from check337 import SOURCE, own, rebuild
from capture337e import cap, check, digest, D
from score334 import metadata
from phase_request_directory_context import Prefix, candidates

NAMES = ('guard', 'supported', 'naive', 'bounded')


def score(dst, base, context, q, actor, *, ahead=False):
    masks = candidates(base, context)
    for name, mask in zip(NAMES, masks, strict=True):
        truth = 1 << q
        for group in ('all', 'q'+str(q), actor + '_q'+str(q)):
            dst[name][group].update(n=1, correct=mask == truth, excluded=not mask & truth,
                                    gained=mask == truth != base, lost=base == truth != mask,
                                    changed=mask != base)
        if actor == 'agent' and q == 0 and context.directory:
            dst[name]['if_lookup_opens_q1'].update(
                n=1, correct=mask == 2, excluded=not mask & 2,
                lost_possible_q1=bool(base & 2 and not mask & 2))
            dst[name]['lead'].update(positive=ahead and mask == truth)
    return masks


def summarize(values):
    return dict(n=len(values), min=min(values), median=median(values), max=max(values))


def old_record(raw, record, guard, prior, total, stats, timing):
    # Rebuild against pinned primary logs and verify the entire reduced input.
    seq = rebuild(raw, record, total)
    check(len(seq) == len(guard) == len(prior))
    truth = raw['truth']
    changes = [v['time_s'] for v in truth]
    episodes = raw.get('episodes', [])
    horizon = raw['observation_end_s']
    calls = own.direct(raw)
    owner = own.compatibility(calls, raw['clients'])
    returns = {a: sorted(x['time_s'] for x in raw['clients'] if x['actor'] == a)
               for a in own.ACTORS}
    starts = [ep['started_s'] for ep in episodes]
    for k, point in enumerate(truth):
        if point['reason'] != 'begin_observation' or not starts or changes[k] >= horizon:
            continue
        j = bisect_right(starts, changes[k])-1
        check(j >= 0 and changes[k] < episodes[j]['ended_s'])
        results = [s for s in returns['agent'] if starts[j] < s < changes[k]]
        check(len(results) == 1)
        timing['return_to_phase_us'].append((changes[k] - results[0])*1e6)
        total.update(preparations=1)

    n = holes = 0
    prev, bound = {}, Counter()
    idle = [u for u in truth if u['reason'] == 'agent_stopped' and u['time_s'] < horizon]
    full = len({r[6] for r in seq}) == 6
    for u in idle:
        k = bisect_right(changes, u['time_s'])
        end = min(u['time_s']+.250, horizon, changes[k] if k < len(changes) else horizon)
        in_time = any(u['time_s'] <= r['time_s'] < end for r in raw['clients']
                      if r['actor'] == 'agent')
        total.update(stops=1, with_return=in_time, full_stops=full,
                     full_stops_with_return=full and in_time)
    for i, e in sorted(calls.items(), key=lambda x:x[1]['received_s']):
        at = e['received_s']
        if at >= horizon:
            continue
        actor, ready = owner[i]
        if actor not in own.ACTORS:
            holes += 1
            continue
        bound[actor] = max(bound[actor], ready)
        directory = e['target'] == 'registry'
        check(not directory or (e['path'], e['method']) == ('/', 'GET'))
        previous = prev.get(actor)
        repeat = bool(previous and previous[0] and previous[1] and previous[2] < at)
        complete = holes == (previous[3] if previous else 0)
        prefix = Prefix(directory, previous is None, repeat, complete, True)
        if directory and repeat:
            total[f'repeat_q{seq[n][6]}_gap{int(not complete)}'] += 1
        check(seq[n][7] == at and seq[n][5] == actor)
        q = seq[n][6]
        ret = returns[actor][bisect_right(returns[actor], at)]
        if actor == 'agent' and q == 0:
            k = bisect_right(changes, at)
            ep = bisect_right(starts, at)-1
            check(directory and ep >= 0 and at < episodes[ep]['ended_s']
                  and truth[k]['reason'] == 'begin_observation' and ret < changes[k])
            timing['binding_to_phase_us'].append((changes[k] - bound[actor])*1e6)
            timing['binding_to_return_us'].append((ret - bound[actor])*1e6)
            timing['arrival_to_phase_us'].append((changes[k] - at)*1e6)
            total.update(preparations_seen=1, prep_first=previous is None,
                         prep_correct_prior=prior[n] == 1, prep_excluded_prior=not prior[n] & 1,
                         positive_before_return=bound[actor] < ret,
                         positive_before_phase=bound[actor] < changes[k])
        score(stats, guard[n], prefix, q, actor, ahead=bound[actor] < ret)
        prev[actor] = (directory, e['status'] == 200, ret, holes)
        n += 1
    check(n == len(seq) and holes == record['miss'])


def bank():
    return {name: defaultdict(Counter) for name in NAMES}


def newer(forecasts):
    # Recover the session lane without using the client actor. Reproduce the
    # actual baseline and reject a stopped or failed lane on the current query.
    fac = old.factories(D.parent/'series335')['guard']
    result = {}
    for j, ((refs, _, _, views), raw) in enumerate(zip(
            metadata(last.ROOT), cap.a.ARCH.m.source(last.ROOT), strict=True)):
        expected = cap.unpack(forecasts[str(j)]['guard'])
        check(len(expected) == len(refs))
        model = old.p.Split(fac)
        previous, received = {}, {}
        data = old.p.streams(raw, j, 'clean')
        for n, ((event, subtype, g, reply, site), ref) in enumerate(zip(data, refs, strict=True)):
            at, call, _, _, _, notes = event
            for note in notes:
                check(note.received < at)
                received[note.token] = note
            mask = model.issue(event, subtype=subtype)
            check(mask == expected[n] and (site == 'registry') == (ref[8][0] == 'registry'))
            lane = model.pending[0] if model.pending else None
            usable = lane is not None and not model.stop_all and lane not in model.failed
            last_call = previous.get(lane)
            receipt = received.get(last_call[0]) if last_call else None
            repeat = bool(receipt and receipt.ok and receipt.after == call.before and last_call[1])
            context = Prefix(site == 'registry', last_call is None, repeat, usable, usable)
            for view, phases in views.items():
                if view not in result:
                    result[view] = bank()
                q = phases[n]
                if view == 'ordered' and ref[2] == 'agent' and q == 0:
                    check(site == 'registry')
                score(result[view], mask, context, q, ref[2], ahead=ref[0] < ref[1])
            if usable:
                previous[lane] = (call.token, site == 'registry')
            ok = model.finish(call.token, authorizations=g, ordinary=reply)
            check(ok or model.stop_all or model.failed)
    return result


def audit():
    path = D.parent/'series335'/'forecasts335.json'
    check(digest(path) == json.loads((HERE/'seal335.json').read_bytes())['forecasts'])
    check(digest(last.F) == json.loads(last.SEAL.read_bytes())['forecasts'])
    guards = json.loads(path.read_bytes())
    previous = json.loads(last.F.read_bytes())
    stats = bank()
    timings, total, breakdown = defaultdict(list), Counter(), {}
    for filename in old.c.ZIPS:
        name = Path(filename).stem
        records = json.loads(zlib.decompress((last.c.OLD/filename).read_bytes()))
        raw = own.runs(SOURCE, name)
        counts = Counter()
        for j, (r, row) in enumerate(zip(raw, records, strict=True)):
            mask = cap.unpack(guards[name][str(j)]['guard'])
            prior = cap.unpack(previous[name][str(j)]['prior_set'])
            old_record(r, row, mask, prior, counts, stats, timings)
        total.update(counts)
        breakdown[name] = counts
    check([stats['guard']['all'][k] for k in ('n', 'correct', 'excluded')] == [269592,267617,469])
    check([total[k] for k in ('preparations_seen', 'prep_correct_prior',
                              'prep_excluded_prior')] == [1221,432,431])
    return dict(older=stats, population=total, files=breakdown, recent=newer(guards['r08b']),
                timing={k:summarize(v) for k,v in timings.items()},
                **{'input_hashes': {k:v[1] for k,v in own.ARCHIVES.items()}})


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    result = audit()
    path = HERE/'directory338.json'
    if sys.argv[1:]:
        with path.open('x', encoding='utf8', newline='\n') as f:
            f.write(json.dumps(result, indent=2, sort_keys=True)+'\n')
    check(json.loads(path.read_bytes()) == result)
    print(result['population'], result['timing'])
