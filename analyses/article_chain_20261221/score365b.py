"""Evaluate the frozen forecasts against retrospective compatibility and scenario truth."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from prefix365b import a, require, ref, selected, cases, forecast, verify_or_write

ARMS = ('union','strict','loose')


def score(outputs):
    refs = selected()
    rows = defaultdict(lambda: [0]*4)
    attribution = defaultdict(lambda: [0]*6)
    covered = Counter()
    pairs = defaultdict(lambda:[0]*4)
    records = defaultdict(Counter)
    changes = defaultdict(lambda: [0]*3)
    unknown = defaultdict(lambda: [0]*4)
    joint = defaultdict(lambda: [0]*4)
    both = defaultdict(lambda: [0]*3)

    for rec in cases():
        key = rec['run_id']
        group = 'paired' if rec['scenario'] else 'single'
        profile = rec['profile']
        forecasts = outputs[key]
        direct = ref.direct(rec)
        links = ref.compatibility(direct,rec['clients'])
        times = [t['time_s'] for t in rec['truth']]
        ordered = []
        matched = defaultdict(lambda:[[],[]])
        last = {}
        local = defaultdict(lambda:[0]*3)
        miss = 0
        ids = [i for i in sorted(direct,key=lambda i:direct[i]['received_s'])
               if direct[i]['received_s'] < rec['observation_end_s']]
        require(ids == list(forecasts))
        for i in ids:
            row = direct[i]
            target,verb,path = row['target'],row['method'],row['path']
            answers = forecasts[i][:3]
            guesses = (None,*forecasts[i][3:])
            role,_ = links[i]
            t = row['received_s']
            rank = bisect_right(times,t)-1
            require(rank >= 0)
            incident_q = rec['truth'][rank]['state']
            covered[group+'/total'] += 1
            if role == 'ambiguous':
                covered[group+'/ambiguous'] += 1
                miss += 1
                truth = {1,1<<incident_q}
                for name,mask in zip(ARMS,answers,strict=True):
                    v = unknown[group+'/'+name]
                    v[0] += int(all(mask==bit for bit in truth))
                    v[1] += int(mask in truth)
                    v[2] += int(all(not mask & bit for bit in truth))
                    v[3] += int(any(not mask & bit for bit in truth))
                continue
            lane = ref.ACTORS.index(role)
            q = incident_q if lane else 0
            bit = 1 << q
            ordered.append([target,verb,re.sub(r'\d+', 'n', path),path,row['status'],role,q,t])
            phase = f'q{q}'
            category = 'incident' if q else 'preparation' if lane else 'routine'
            tags = ['all',phase,category,profile]
            if lane in last and last[lane] != q:
                tags += ['transition','into_'+phase]
            last[lane] = q
            if incident_q and group=='paired':
                matched[rank,target,verb,path][lane].append((q,answers,guesses))
            for name,mask,guess in zip(ARMS,answers,guesses,strict=True):
                require(mask and not mask & ~answers[0])
                correct = int(mask==bit)
                excluded = int(not mask & bit)
                for tag in tags:
                    tagname = '/'.join((group,name,tag))
                    v = rows[tagname]
                    v[0] += 1
                    v[1] += correct
                    v[2] += excluded
                    v[3] += 1-correct-excluded
                    if group == 'paired' and correct:
                        z = joint[tagname]
                        z[0] += 1
                        z[1 if guess==lane else 2 if guess is None else 3] += 1
                    if guess is not None:
                        d = attribution[tagname]
                        d[0] += 1
                        d[1] += int(guess!=lane)
                        d[2] += int(answers[0]!=mask)
                        d[3] += int(excluded and (answers[0] & bit)!=0)
                        d[4] += int(answers[0]==bit and not correct)
                        d[5] += int(correct and answers[0]!=bit)
                v = local[name,q]
                v[0] += 1
                v[1] += correct
                v[2] += excluded
        require(ordered==refs[key]['rows'] and miss==refs[key]['miss'])
        for name in ARMS:
            per_phase = [v for (arm,k),v in local.items() if arm==name]
            passed = all(5*c>=4*n and 20*e<=n for n,c,e in per_phase)
            records[group+'/'+name]['records'] += 1
            records[group+'/'+name]['passed_present'] += int(passed)
            records[group+'/'+name]['six_present'] += int(len(per_phase)==6)
            records[group+'/'+name]['six_passed'] += int(len(per_phase)==6 and passed)
            x = sum(c for n,c,e in per_phase)-sum(c for (arm,k),(n,c,e) in local.items() if arm=='union')
            changes[group+'/'+name][0 if x>0 else 1 if x==0 else 2] += 1
        for left,right in matched.values():
            for (zero,routine,gu),(q,incident,gv) in zip(left,right):
                require(zero == 0 and q>0)
                for name,u,v,i,j in zip(ARMS,routine,incident,gu,gv,strict=True):
                    for tag in ['all',f'q{q}']:
                        p = pairs[name+'/'+tag]
                        b = both[name+'/'+tag]
                        b[0] += 1
                        b[1] += int(i==0 and j==1)
                        b[2] += int(i==0 and j==1 and u==1 and v==1<<q)
                        p[0] += 1
                        p[1] += int(u==1 and v==1<<q)
                        p[2] += int(not u & 1 or not v & (1<<q))
                        p[3] += int(u==v)
    require(all(sum(r[1:])==r[0] for r in rows.values()))
    require(all(sum(z[1:])==z[0]==rows[k][1] for k,z in joint.items()))
    require(rows['single/union/all']==rows['single/strict/all']==rows['single/loose/all'])
    return dict(columns=['known','exact','excluded','uncertain'],rows=rows,
                joint=joint,joint_columns=['correct_phase','also_right_lane','no_lane_choice','wrong_lane'],
                both=both,both_columns=['pairs','both_right_lanes','both_right_lanes_and_phases'],
                coverage=covered,unknown=unknown,unknown_columns=['min_exact','max_exact','min_excl','max_excl'],
                attribution=attribution,attribution_columns=['selected','wrong_lane','changed','new_exclusion',
                                                            'lost_correct','new_correct'],
                pair_columns=['total','both_exact','any_exclusion','same_mask'],pairs=pairs,
                records=records,changes=changes,change_columns=['better','equal','worse'])


if __name__ == '__main__':
    forecasts,seal = forecast()
    require(a.encode(json.loads((HERE/'seal365b.json').read_bytes())) == a.encode(seal))
    metrics = score(forecasts)
    supplements = {key:metrics.pop(key) for key in ('joint','joint_columns','both','both_columns')}
    verify_or_write('results365b.json', dict(seal=seal['sha256'],**metrics))
    verify_or_write('joint365b.json', dict(seal=seal['sha256'],**supplements))
    for k in ARMS:
        print(k,metrics['rows']['paired/'+k+'/all'],metrics['pairs'][k+'/all'])
    print(metrics['coverage'])
