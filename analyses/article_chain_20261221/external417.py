"""External check of the prespecified job-start proxy in PLAN417.md.

Public GitHub Actions metadata, issue and Discourse revisions only. No
artifacts, run logs, repository contents or personal details are persisted.
The new control dates precede the exploratory data, not a forward split.
"""
from collections import Counter
from datetime import datetime
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hot415 import check, digest, read_only, save

API = 'https://api.github.com/repos/'
WORKFLOW = API+'Cosmian/kms/actions/workflows/test-ansible.yml/runs?event=schedule&created='
INSTALL = 'Install collection dependencies'
STEPS = ('Build collection for local Molecule testing',
         'Install collection for local Molecule testing',
         'Test module utilities', 'Sanity tests',
         'Lint collection', 'Test roles with Molecule')
KNOWN = {52035550824, 52199583255, 52422754281}
PROVIDER = 'https://forum.ansible.com'
CONSUMER = 'https://discourse.roots.io'


def data(url):
    try:
        return json.loads(read_only(url))
    except OSError as exc:
        raise OSError('metadata unavailable at '+url) from exc


def ms(t):
    dt = datetime.fromisoformat(t)
    check(dt.utcoffset().total_seconds()==0 and dt.microsecond%1000==0)
    return (dt.toordinal()*86400+dt.hour*3600+dt.minute*60+dt.second)*1000+dt.microsecond//1000


def revision(site,topic,post,num,phrase):
    first = data(f'{site}/t/{topic}.json')['post_stream']['posts'][0]
    check(first['id']==post and first['post_number']==1)
    history = []
    for i in range(2,num+1):
        obj = data(f'{site}/posts/{post}/revisions/{i}.json')
        check(obj['post_id']==post and obj['current_revision']==i)
        body = obj['body_changes']['inline_markdown']
        added = ' '.join(re.findall(r'<ins>(.*?)</ins>',body,re.S))
        history.append((ms(obj['created_at']),phrase in re.sub('<[^>]+>','',added)))
    check([k for _,k in history]==[False]*(num-2)+[True])
    return history[-1][0], history[-1][0]-ms(first['created_at'])


def attempt(repo,run):
    doc = data(API+f'{repo}/actions/runs/{run}/attempts/1/jobs')
    jobs = doc['jobs']
    check(doc['total_count']==len(jobs)==len({j['id'] for j in jobs}))
    check(all(j['run_id']==run and j['run_attempt']==1 for j in jobs))
    return jobs


def item(j):
    return [j.get(k) for k in ('name','started_at','completed_at','conclusion')]


def outcome(x):
    return {'success':'success','failure':'failure','skipped':'skipped'}.get(x,'unknown')


def forklift():
    repo,run = 'kubev2v/forklift',52087592981
    issue = data(API+repo+'/issues/10841')
    check('/runs/'+str(run) in issue['body'] and '503' in issue['body'])
    jobs = attempt(repo,run)
    builds = [j for j in jobs if j['name'].startswith('build_push (')]
    rest = [j for j in jobs if j not in builds]
    check(len(builds)==15 and len(rest)==2)
    check(len({j['created_at'] for j in builds})==1)
    failed, = [j for j in builds if j['conclusion']=='failure']
    point = ms(failed['completed_at'])
    counts = Counter()
    for j in builds:
        step, = [s for s in j['steps'] if s['name'].startswith('Build and push ')]
        counts['build_step_'+outcome(step['conclusion'])] += 1
        counts['job_matches_step'] += int(step['conclusion']==j['conclusion'])
        if j==failed:
            check('forklift-operator' in step['name'])
            counts['success_steps_after_failure_in_job'] = sum(
                s['number']>step['number'] and s['conclusion']=='success' for s in j['steps'])
        else:
            counts['peers_running'] += int(ms(j['started_at'])<point<ms(j['completed_at']))
            counts['peers_accepted_but_started_later'] += int(ms(j['created_at'])<point<ms(j['started_at']))
    return dict(counts=dict(counts), jobs=len(jobs), builds=len(builds),
                report_after_failure_ms=ms(issue['created_at'])-point,
                last_peer_finish_after_failure_ms=max(ms(j['completed_at']) for j in builds)-point,
                skipped_with_equal_times_no_steps=sum(
                    j['conclusion']=='skipped' and j['started_at']==j['completed_at']
                    and j['started_at'] and not j['steps'] for j in rest),
                pin=digest(sorted([[item(j),[item(s) for s in j['steps']]] for j in jobs])))


def unique_step(job,name):
    found = [s for s in job['steps'] if s['name']==name]
    return found[0] if len(found)==1 else {}


def prediction(install):
    # Step outcome becomes available AFTER install; no observed receipt time.
    status = outcome(install.get('conclusion'))
    return {'success':'yes','failure':'no'}.get(status,'unknown')


def compare(p,y):
    if 'unknown' in (p,y):
        return 'unresolved'
    if p=='yes':
        return 'tp' if y=='yes' else 'fp'
    return 'fn' if y=='yes' else 'tn'


def cohort(lo,hi,restored=None):
    spec = f'2026-12-{lo:02d}..2026-12-{hi:02d}'
    doc = data(WORKFLOW+spec)
    runs = doc['workflow_runs']
    check(doc['total_count']==len(runs)==len({r['id'] for r in runs}))
    check(all(r['event']=='schedule' and r['created_at'][:8]=='2026-12-' and
              lo<=int(r['created_at'][8:10])<=hi for r in runs))
    dates = {r['created_at'][:10] for r in runs}
    stats = Counter()
    matrix = {key: Counter(dict.fromkeys(('tp','tn','fp','fn','unresolved'),0))
              for key in ('after_install','started','positive_duration')}
    pins = []
    failed = set()
    ok = []
    for run in sorted(r['id'] for r in runs):
        job, = attempt('Cosmian/kms',run)
        ins = unique_step(job,INSTALL)
        p = prediction(ins)
        if p=='no':
            failed.add(run)
        stats['install_'+outcome(ins.get('conclusion'))] += 1
        stats['job_'+outcome(job.get('conclusion'))] += 1
        if p=='yes' and job['conclusion']=='success':
            ok.append(ms(job['completed_at']))
        targets = [unique_step(job,s) for s in STEPS]
        pins.append((run,item(job),item(ins),[item(s) for s in targets]))
        for s in targets:
            stats['requested'] += 1
            label = outcome(s.get('conclusion'))
            stats[label] += 1
            y = {'success':'yes','failure':'yes','skipped':'no'}.get(label,'unknown')
            begin,end = s.get('started_at'),s.get('completed_at')
            if begin and end:
                check(ms(end)>=ms(begin))
                stats['equal_'+label] += int(ms(begin)==ms(end))
            guess = p
            if (not ins.get('completed_at') or not begin or not ins.get('number')
                    or s.get('number',0)<=ins['number'] or ms(ins['completed_at'])>ms(begin)):
                guess = 'unknown'
            elif ms(ins['completed_at'])==ms(begin):
                stats['same_second_as_install'] += 1
            else:
                stats['strictly_after_install'] += 1
            matrix['after_install'][compare(guess,y)] += 1
            matrix['started'][compare(('yes' if begin else 'no') if s else 'unknown',y)] += 1
            positive = ('yes' if ms(end)>ms(begin) else 'no') if begin and end else 'unknown'
            matrix['positive_duration'][compare(positive,y)] += 1
    check(all(sum(v.values())==6*len(runs) for v in matrix.values()))
    result = dict(span=spec,runs=len(runs),missing_days=hi-lo+1-len(dates),
                  stats=dict(stats),comparisons=matrix,pin=digest(pins))
    if restored is not None:
        report = data(API+'Cosmian/kms/issues/1899')
        check(failed==KNOWN and all(str(i) in report['body'] for i in failed)
              and '503' in report['body'])
        result['reported_failed_runs_matched'] = len(failed)
        result['first_success_after_report_before_service_post_ms'] = (
            restored-min(t for t in ok if t>ms(report['created_at'])))
    return result


def audit():
    supplier,x = revision(PROVIDER,47041,142639,5,'Collection and role downloads are enabled')
    customer,y = revision(CONSUMER,31346,95024,4,'installed the six default roles')
    result = dict(forum=dict(provider_revision_lag_ms=x,consumer_revision_lag_ms=y,
                             revision_gap_ms=customer-supplier),forklift=forklift())
    result['exploratory'] = cohort(24,31,supplier)
    print('Exploratory cohort verified',flush=True)
    result['control'] = cohort(10,23)
    return result


if __name__=='__main__':
    result = audit()
    save('external417.json',result)
    print(json.dumps(result,indent=2))
