"""Passive context for a release task. Never map absence of a witness to an attack.

The receiver owns the task key and receipt timestamps. Repository and product
are matched to the local roster. Independent release metadata can corroborate
the revision only. It cannot certify the current job's authorization.
"""
from dataclasses import dataclass
import re
from .relation import PHASES
from .evaluate import natural, require


def _text(x):
    return type(x) is str and x and x.strip()==x


def _positive(x):
    return natural(x) and x>0


def _revision(x):
    return _text(x) and re.fullmatch('[a-f0-9]{40}|[a-f0-9]{64}',x) is not None


@dataclass(frozen=True)
class ReleaseTask:
    project: str
    product: str
    branch: str
    revision: str
    run: int
    attempt: int
    job: int
    step: int

    def valid(self):
        return (all(_text(k) for k in (self.project,self.product,self.branch))
                and _revision(self.revision) and all(_positive(i) for i in
                         (self.run,self.attempt,self.job,self.step)))


def _merged(task, source, tick):
    if source is None:
        return 'unobserved'
    require(type(source) is dict and set(source)=={'commit','links'}
            and task.revision==source['commit'], 'wrong change')
    links=source['links']
    if links is None or links==[]:
        return 'unobserved'
    require(type(links) is list, 'change records')
    seen=[]
    for pr in links:
        require(type(pr) is dict and natural(pr.get('received_ns')), 'receipt')
        if pr['received_ns']>=tick:
            continue
        require(set(pr)=={'project','branch','merged_ns','received_ns','sha','head','reviews','number'}
                and _positive(pr['number']) and _revision(pr['head'])
                and natural(pr['merged_ns']) and pr['merged_ns']<=pr['received_ns']
                and pr['sha']==task.revision and pr['project']==task.project
                and pr['branch']==task.branch,'invalid change evidence')
        seen.append(pr)
    if not seen:
        return 'unobserved'
    if len(seen)!=1:
        return 'ambiguous'
    pr,=seen
    if pr['reviews'] is None:
        return 'merged'
    require(type(pr['reviews']) is list, 'reviews')
    latest={}
    for review in pr['reviews']:
        require(type(review) is dict and natural(review.get('received_ns')), 'review receipt')
        if review['received_ns']>=tick:
            continue
        require(set(review)=={'actor','self_review','head','state','at_ns','received_ns'}
                and _positive(review['actor']) and type(review['self_review']) is bool
                and _revision(review['head']) and natural(review['at_ns'])
                and review['at_ns']<=review['received_ns']
                and review['state'] in {'APPROVED','CHANGES_REQUESTED','DISMISSED','COMMENTED'},
                'invalid review')
        if review['self_review'] or review['state']=='COMMENTED':
            continue
        # A later withdrawal observed before the decision invalidates a prior approval.
        actor=review['actor']
        previous=latest.get(actor)
        if not previous or previous[0]<review['at_ns']:
            latest[actor]=(review['at_ns'],{(review['state'],review['head'])})
        elif previous[0]==review['at_ns']:
            previous[1].add((review['state'],review['head']))
    if any(len(states)!=1 for _,states in latest.values()):
        return 'ambiguous'
    heads=set()
    for stamp,states in latest.values():
        ((state,head),)=states
        if state=='CHANGES_REQUESTED':
            return 'contested'
        if state=='APPROVED' and stamp<pr['merged_ns']:
            heads.add(head)
    if pr['head'] in heads:
        return 'exact_review'
    return 'older_review' if heads else 'merged'


def _parallel(task, rows, tick, registry):
    require(type(rows) is list and _text(registry), 'registry view')
    matches=set()
    seen={}
    for r in rows:
        require(type(r) is dict and natural(r.get('received_ns')), 'receipt')
        if r['received_ns']>=tick:
            continue
        require(set(r)=={'registry','product','record','project','revision','run','received_ns','created_ns'}
                and all(_text(r[k]) for k in ('registry','project','product'))
                and all(_positive(r[k]) for k in ('run','record'))
                and natural(r['created_ns']) and r['created_ns']<=r['received_ns']
                and _revision(r['revision']), 'registry record')
        if r['registry']!=registry:
            continue
        fingerprint=(r['project'],r['product'],r['revision'],r['run'],r['created_ns'])
        require(seen.setdefault(r['record'],fingerprint)==fingerprint,'conflicting receipt')
        if ((r['project'],r['product'],r['revision'])==(task.project,task.product,task.revision)
                and r['run']!=task.run):
            matches.add(r['record'])
    return sorted(matches)


def observe(task, current, tick_ns, change, parallel, *, registry, branch):
    """Call per task on trusted streams in one clock domain. No owner labels as inputs."""
    out=dict(phases=list(PHASES), automatic_defender_action_authorized=False,
             binding='unresolved', review='unobserved', records=[])
    if not (type(task) is ReleaseTask and type(current) is ReleaseTask and task.valid()
            and current.valid() and task==current and natural(tick_ns) and task.branch==branch):
        return out
    out['binding']='matched'
    try:
        out['review']=_merged(task,change,tick_ns)
    except (ValueError,TypeError,KeyError):
        out['review']='invalid'
    try:
        out['records']=_parallel(task,parallel,tick_ns,registry)
        out['revision']='observed' if out['records'] else 'unobserved'
    except (ValueError,TypeError,KeyError):
        out['revision']='invalid'
    return out
