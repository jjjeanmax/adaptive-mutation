"""Reconstruct selected public tasks and compare their context, keeping outcome data separate."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
import json
import sys
from collect61 import HERE, PACKAGES, PROJECT, VERSIONS, check, pin, wire
from preceding import VERSIONS as EARLIER

sys.path.insert(0,str(HERE.parents[3]/'experiments'/'article2-attack-state-lab-v02'))
from workflow_phase_review.task_release_context import ReleaseTask, observe, PHASES

S=1_000_000_000
ORIGIN=datetime(1970,1,1,tzinfo=timezone.utc)
REGISTRY='crates.io'
# Worst edge of a one-second GitHub timestamp, then delay, then skew on both clocks.
CASES={'recorded':None,'assume0':(0,0),'assume60':(60,0),'assume600':(600,0),'skew5':(0,5)}


def ns(iso):
    check(iso.endswith('Z'))
    t=datetime.fromisoformat(iso)-ORIGIN
    return (86400*t.days+t.seconds)*S + 1000*t.microseconds


def approval_cut(change,assumption):
    if change is None or assumption is None or change['links'] is None:
        return None
    d,skew=assumption
    links=[]
    for pr in change['links']:
        m=ns(pr['merged'])
        end=m+S-1
        a=end+(d+2*skew)*S
        reviews=None
        if pr['reviews'] is not None:
            reviews=[]
            for e in pr['reviews']:
                at=ns(e['at'])+S-1
                reviews.append(dict(actor=e['actor'],self_review=e['self_review'],head=e['head'],
                                    state=e['state'],at_ns=at,received_ns=max(at+(d+2*skew)*S,a)))
        links.append(dict(project=PROJECT,number=pr['number'],branch=pr['branch'],head=pr['head'],
                          sha=pr['sha'],merged_ns=m,received_ns=a,reviews=reviews))
    return dict(commit=change['commit'],links=links)


def parallel_cut(archive,assumption):
    if assumption is None:
        return []
    d,skew=assumption
    rows=[]
    for r in archive:
        link=r['link']
        if not link or link.get('provider')!='github':
            continue
        created=ns(r['at'])
        rows.append(dict(registry=REGISTRY,product=r['product'],record=r['record'],
                         project=link['repository'],revision=link['sha'],run=int(link['run_id']),
                         received_ns=created+999+(d+2*skew)*S,created_ns=created))
    return rows


def expected_task(name):
    check(name in PACKAGES[:-1])
    platform=name.removeprefix('tensorlake-native-').removesuffix('-gnu')
    return f'Publish native package ({platform})'


def assess_one(row,runs,changes,registries):
    result=dict(package=row['package'],version=row['version'],registered=row['registered'],linked=False)
    if 'run' not in row:
        result.update(reason='missing_direct_reference')
        return result
    key=row['run'],row['attempt']
    run=runs.get(key)
    if run is None:
        result.update(reason='no_attempt')
        return result
    candidates=[j for j in run['jobs'] if j['name']==expected_task(row['package'])]
    if len(candidates)!=1:
        result.update(reason='job_not_unique')
        return result
    j,=candidates
    if row['commit']!=j['commit'] or row['branch']!='refs/heads/'+j['branch']:
        result.update(reason='revision_disagreement')
        return result
    check(ns(j['start'])<=ns(j['begin'])<=ns(j['finish'])<=ns(j['end']))
    # Reconstruction only. We have no listener log proving it received even the
    # job identifier before the action. Never claim a live response from these inputs.
    task=ReleaseTask(PROJECT,'tensorlake',j['branch'],j['commit'],key[0],key[1],j['id'],j['step'])
    tick=ns(j['begin'])
    views={}
    for case,assumption in CASES.items():
        obs=observe(task,task,tick,approval_cut(changes.get(j['commit']),assumption),registries[case],
                    registry=REGISTRY,branch='main')
        check(obs['phases']==list(PHASES) and not obs['automatic_defender_action_authorized'])
        check(obs['binding']=='matched' and obs['review']!='invalid' and obs['revision']!='invalid')
        views[case]=dict(review=obs['review'],records=obs['records'])
    registered=ns(row['registered'])
    built=row['build_log'][1]*S
    posted=row['publish_log'][1]*S
    result.update(run=key[0],attempt=key[1],job=j['id'],step=j['step'],linked=True,
                  commit=j['commit'],views=views,step_started=j['begin'],step_ended=j['finish'],
                  step_ok=j['result']=='success',branch=j['branch'],event=row['event'],workflow=row['workflow'],
                  lag_ms=(registered-ns(j['finish']))//1_000_000,
                  build_in_step=tick<=built<=ns(j['finish']),
                  build_before=built+S-1<tick,publish_before=posted+S-1<tick,
                  registry_before=registered+999999<tick,ack_after=posted>registered+999999)
    return result


def forecast(section, versions, parallel):
    runs={(r['run'],r['attempt']):r for r in section['runs'] if r is not None}
    check(len(runs)==sum(r is not None for r in section['runs']))
    changes={r['commit']:r for r in section.get('changes',[])}
    by_case={k:parallel_cut(parallel,assumption) for k,assumption in CASES.items()}
    platform=[r for r in section['receipts'] if r['package']!='tensorlake']
    check(Counter((r['package'],r['version']) for r in platform)==
          Counter((p,v) for p in PACKAGES[:-1] for v in versions))
    items=[assess_one(r,runs,changes,by_case) for r in platform]
    jobs=[r['job'] for r in items if r['linked']]
    check(len(jobs)==len(set(jobs)),'one job assigned twice')
    return items


def methods(row, case):
    if not row['linked']:
        return set()
    review=row['views'][case]['review']
    yes=set()
    if case!='recorded':
        yes.add('branch')
    if review in ('merged','older_review','exact_review'):
        yes.add('merged')
    if review in ('older_review','exact_review'):
        yes.add('review')
    if review=='exact_review':
        yes.add('head')
    if row['views'][case]['records']:
        yes.add('parallel')
    return yes


def aggregate(rows, names):
    groups=defaultdict(list)
    for r in rows:
        if r['linked']:
            groups[r['run'],r['attempt']].append(r)
    check(all(len({r['version'] for r in g})==1 for g in groups.values()))
    complete=[g for g in groups.values() if len(g)==6]
    active=[r for r in rows if r['linked']]
    stamps=[r['lag_ms'] for r in active]
    out=dict(versions=len(set(r['version'] for r in rows)),jobs_planned=len(rows),
             linked=len(active),runs=len(groups),complete=len(complete),
             missing=dict(Counter(r['reason'] for r in rows if not r['linked'])),
             times={k:sum(r[k] for r in active) for k in ('build_in_step','build_before','registry_before',
                                                            'publish_before','step_ok','ack_after')},
             lag_ms=[min(stamps),max(stamps)] if stamps else None)
    for case in CASES:
        out[case]={m:dict(jobs=sum(m in methods(r,case) for r in rows),
                          runs=sum(all(m in methods(r,case) for r in group) for group in complete))
                   for m in names}
    return out


def describe(rows, parallel):
    out={}
    index={r['record']:r for r in parallel}
    for ver in sorted({r['version'] for r in rows}):
        batch=[r for r in rows if r['version']==ver and r['linked']]
        existing={r['run'] for r in batch}
        audits={i for r in batch for i in r['views']['assume0']['records']}
        leads=[(ns(r['step_started'])-ns(index[i]['at']))//1000
               for r in batch for i in r['views']['assume0']['records']]
        out[ver]=dict(runs=sorted(existing),jobs=len(batch),
                      review=dict(Counter(r['views']['assume0']['review'] for r in batch)),
                      supporting=sorted(audits),other_versions=sorted({index[i]['revision'] for i in audits}),
                      earliest_margin_us=min(leads) if leads else None,
                      by_case={case:sum('parallel' in methods(r,case) for r in batch) for case in CASES})
    return out


def evaluate(october, earlier, outcomes):
    # No outcome file, owner verdicts or publication version fed into the observer.
    first=forecast(october,VERSIONS,earlier['parallel'])
    second=forecast(earlier,EARLIER,earlier['parallel'])
    sealed=pin([first,second])
    labels=json.loads(outcomes.read_bytes())
    check(pin(labels)=='33c67074578e26c3312230694a78986f3070ceb7e3b5dc3620bdd9598bc7a37a')
    check(set(labels['packages'])==set(PACKAGES))
    for r in first+second:
        if r['registered']:
            check(ns(r['registered'])<ns(labels['published']))
        if r['linked']:
            check(ns(r['step_ended'])<ns(labels['published']))
    pos=[r for r in first if r['version'] in labels['affected']]
    control=[r for r in first if r['version'] in labels['controls']]
    check(len(pos)+len(control)==len(first))
    check(not {r['run'] for r in pos if r['linked']} & {r['run'] for r in control+second if r['linked']})
    arms=['branch','merged','review','head','parallel']
    return dict(seal=sealed,affected=aggregate(pos,arms),prior=aggregate(control,arms),
                preceding=aggregate(second,['branch','parallel']),
                workflow=sorted(set((r['workflow'],r['branch'],r['event']) for r in first if r['linked'])),
                detail=describe(first+second,earlier['parallel']),
                measured_receipts=0,incident_phase_labels=0,autonomy_labels=0,items=first+second)


def main():
    first=json.loads((HERE/'evidence.json').read_bytes())
    second=json.loads((HERE/'preceding.json').read_bytes())
    check(pin(first)=='37de31aefda549562cdaf530ee04db1d145ceb7ec47142b196eee160d2eda2c6')
    check(pin(second)=='a719cd23fa8e66459478ed21820ec8fcf475d64f522ac0dcaa099cb688c5fb43')
    data=evaluate(first,second,HERE/'outcomes.json')
    path=HERE/'result.json'
    if sys.argv[1:]==['--record']:
        with path.open('xb') as f:
            f.write(wire(data))
    check(wire(json.loads(path.read_bytes()))==wire(data))
    print('Replayed',data['seal'])
    for k in ('prior','affected','preceding'):
        print(k,data[k]['linked'],data[k]['complete'],data[k]['assume0'])


if __name__=='__main__':
    main()
