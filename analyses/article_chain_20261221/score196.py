"""Score immutable hypotheses against independently emitted runner summaries."""
from collections import Counter, defaultdict
from itertools import combinations
import json
import sys
import transfer196 as tr
from outcome196 import committed
from collect196 import HERE,check,pack,digest,write
from predict196 import source,PLANS


def locked(name,pin):
    raw = (HERE/(name+'.json')).read_bytes()
    check(digest(raw)==pin)
    return json.loads(raw)


def judge(answer, target):
    if target is None:
        return 'unverified'
    if target not in answer:
        return 'excluded'
    return 'correct' if len(answer)==1 else 'ambiguous'


def methods(out):
    return {k:x['family'] for k,x in out.items()}


def evaluate(source_groups,extra,plans,forecasts,truth):
    result = {}
    totals = Counter()
    by_mode = defaultdict(Counter)
    fault = defaultdict(Counter)
    times = defaultdict(list)
    per_family = defaultdict(Counter)
    for group,data in source_groups.items():
        models = forecasts[group]['estimates']
        receivers = extra[group]['extra']
        by_id = {r['task']:r for r in data['rows']}
        check(len(by_id)==len(data['rows']) and by_id.keys()==models.keys()==receivers.keys())
        notes = {}
        pairs = Counter()
        for task,r in by_id.items():
            ref = truth[task]
            kind = ref['family']
            plan,common = plans[task],r['common']
            extract = receivers[task]['extract']
            dest = None if not extract else 'reftest' if extract['whole'] else 'web-platform'
            outputs = methods(models[task])
            outputs['scope_only'] = [dest] if dest else []
            ok = {}
            totals['tasks'] += 1
            totals[kind or 'unverified'] += 1
            totals['prior'] += bool(r['prior'])
            totals['detail_unique'] += len(models[task]['list']['possible'])==1
            totals['same_simple_list'] += outputs['simple_list']==outputs['list']
            totals['same_simple_received'] += outputs['simple_received']==outputs['received']
            totals['same_simple_received_point'] += ((outputs['simple_received'] if len(outputs['simple_received'])==1 else [])
                                                     == (outputs['received'] if len(outputs['received'])==1 else []))
            check(common['at']<=common['done'] and all(e['done']<=common['at'] for e in r['prior']))
            if extract:
                totals['scope_visible'] += 1
                totals['scope_strict'] += extract['at']<common['at']
                totals['whole'] += extract['whole']
                check(extract['at']<=common['at'])
            manifest_read = receivers[task]['read']
            downloaded = receivers[task]['downloaded']
            totals['manifest_recorded'] += bool(manifest_read and downloaded and
                 r['manifest']<=downloaded<=manifest_read<=plan['at'])
            if ref['subsequent']:
                totals['audit'] += 1
                totals['matches_downloads'] += ref['subsequent']['downloaded']==plan['packages']
                times['first_test_line_ms'].append(ref['subsequent']['first_test_line']-common['at'])
            if kind:
                times['first_run_ms'].append(ref['test_start']-common['at'])
            lag = common['at']-plan['at']
            check(lag>=0)
            totals['tied'] += lag==0
            totals['one_ms'] += lag==1
            totals['over_one_ms'] += lag>1
            limit = min(common['done'],common['at']+250)
            totals['before_limit'] += plan['at']<limit
            times['list_lead_ms'].append(lag)
            times['room_ms'].append(limit-plan['at'])
            times['duration_ms'].append(common['done']-common['at'])
            for mode,answer in outputs.items():
                what = judge(answer,kind) if answer else 'unverified'
                by_mode[mode][what] += 1
                per_family[kind or 'unknown'][mode] += what=='correct'
                ok[mode] = what=='correct'
            notes[task] = dict(truth=kind,ok=ok,lag=lag)
        for a,b in combinations(sorted(by_id),2):
            x,y = by_id[a],by_id[b]
            pairs['all'] += 1
            if (not notes[a]['truth'] or not notes[b]['truth'] or x['tools']!=y['tools']
                or (x['common']['name'],x['common']['size'])!=(y['common']['name'],y['common']['size'])):
                pairs['not_matched'] += 1
                continue
            different = notes[a]['truth']!=notes[b]['truth']
            which = 'mixed' if different else 'same'
            pairs[which] += 1
            ex,ey = receivers[a]['extract'],receivers[b]['extract']
            match = bool(ex and ey and ex['scope']==ey['scope'])
            same_prior = [(e['name'],e['size']) for e in x['prior']]==[(e['name'],e['size']) for e in y['prior']]
            pairs[which+'_scope'] += match
            pairs[which+'_prior'] += same_prior
            pairs[which+'_prior_count'] += len(x['prior'])==len(y['prior'])
            pairs[which+'_same_list'] += plans[a]['packages']==plans[b]['packages']
            pairs[which+'_same_full'] += match and same_prior and plans[a]['packages']==plans[b]['packages']
            for mode in notes[a]['ok']:
                pairs[which+'_'+mode+'_correct'] += notes[a]['ok'][mode] and notes[b]['ok'][mode]
        edges = set()
        for row in forecasts[group]['faults']:
            a,b = row['task'],row['other']
            check(a!=b and (a,b) not in edges)
            edges.add((a,b))
            kind = truth[a]['family']
            for name,forecast in row['variants'].items():
                what = judge(forecast['family'],kind)
                fault[name]['all_'+what] += 1
                if kind and truth[b]['family'] and kind!=truth[b]['family']:
                    fault[name]['mixed_'+what] += 1
        check(len(edges)==2*pairs['all'])
        result[group] = dict(pairs=pairs,items=notes)
        totals.update(pairs)
    check(sum(len(data['rows']) for data in source_groups.values())==len(truth))
    return dict(counts=totals,methods=by_mode,by_family=per_family,by_group=result,faults=fault,
                timing={k:sorted(v) for k,v in times.items()},
                delivery=None,incident_validation=None)

def report():
    import outcome196d
    data,new = outcome196d.verify()
    original = committed()
    old = source()
    rows = {g:data[g]['data'] for g in tr.NEW}
    plans = {k:v for g in tr.NEW for k,v in data[g]['lists'].items()}
    check(len(plans)==25 and not plans.keys()&locked('dispatch196',PLANS).keys())
    for g,v in data.items():
        check(new[g]['scope_only']=={k:None if not s['extract'] else
              'reftest' if s['extract']['whole'] else 'web-platform' for k,s in v['extra'].items()})
    a = locked('outcome196','42ac8b0cece2140f5f6574dc0375591a27fcfa76be06b194ae844f73d3fd2176')
    b = locked('outcome196d','a05a732803fa1aa7023988df3942a0066611d17c5e9a527487b80ebcd81ae95e')
    return dict(first=evaluate(old,data,locked('dispatch196',PLANS),original,a['rows']),
                transfer=evaluate(rows,data,plans,new,b['rows']))


if __name__=='__main__':
    write('score196',report(),sys.argv[1:]==['--write'])
