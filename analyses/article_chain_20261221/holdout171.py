"""Passive analysis of the public, de-identified GUIDE Test v2.

Only pre-existing organization partitions and 148 forecasts are used. Select
pairs before using grades: same organization, first signal and nonempty set
of exact typed objects, no case reuse, consecutive distinct singleton times.
Hypothesis: a different signature in the last day on the exact same set of
objects provides evidence for TP. Control removes identity, retaining counts.
Resolve an ambiguous context148 answer to TP only with this evidence. Require
more correctly than reversely ordered mixed pairs than the count control and
more correct TP without extra BP errors, in each held-out split. No phase label.
"""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import groupby
import json
from pathlib import Path
import sys

import context148 as ctx
from context148 import old, base, check, pc, TP, BP, FP, HERE

OUTPUT = HERE/'holdout171.json'
VIEWS = ('context','counts','identity')
TYPES = tuple(old.FIELDS)


def observe(history, key, signature, at):
    """Keep the last two distinct signatures, sufficient to query a mismatch."""
    prior = history.get(key,())
    return int(any(t >= at-base.DAY and s!=signature for t,s in prior))


def advance(history,key,signature,at):
    prior = history.get(key,())
    history[key] = [(at,signature)]+[(t,s) for t,s in prior if s!=signature][:1]


def project(records):
    """Compute before revealing labels or results. Equal times are simultaneous."""
    count_history,identity_history = {},{}
    for t,batch in groupby(sorted(records,key=lambda r:r[0]),key=lambda r:r[0]):
        pending = []
        for _,case,(sig,objects) in batch:
            if not objects:
                continue
            counts = Counter(k for k,_ in objects)
            check(counts.keys()<=set(TYPES),'unsupported kind')
            shape = tuple(counts[k] for k in TYPES)
            control = observe(count_history,shape,sig,t)
            exact = observe(identity_history,objects,sig,t)
            check(exact<=control,'history mismatch')
            yield case,t,sig,objects,shape,control,exact
            pending.append((sig,objects,shape))
        for sig,objects,shape in pending:
            advance(count_history,shape,sig,t)
            advance(identity_history,objects,sig,t)


def disjoint(cells):
    """Drop all ties instead of imposing an artificial within-time order."""
    pairs = []
    tied = unpaired = 0
    for records in cells.values():
        singles = []
        for _,group in groupby(sorted(records,key=lambda r:r[0]),key=lambda r:r[0]):
            block = list(group)
            if len(block)>1:
                tied += len(block)
            else:
                singles.append(block[0][1])
        unpaired += len(singles)%2
        pairs.extend(zip(singles[::2],singles[1::2]))
    check(len(set(k for p in pairs for k in p))==2*len(pairs),'case reuse')
    return sorted(pairs),tied,unpaired


def prepare(organizations,guards,side):
    cells = defaultdict(list)
    predictions = {}
    evidence = {}
    commitments = sha256()
    for org in sorted(organizations):
        if base.sample(org)!=side:
            continue
        for case,t,sig,objects,shape,control,exact in project(organizations[org]):
            k = org,case
            check(k not in predictions,'duplicate case')
            old_mask = guards[k]
            masks = tuple(pc.TP_ONLY if x and old_mask==pc.BOTH else old_mask
                          for x in (0,control,exact))
            predictions[k] = masks
            evidence[k] = (control,exact)
            cells[org,sig,objects].append((t,k))
    pairs,tied,unpaired = disjoint(cells)
    check(2*len(pairs)+tied+unpaired==len(predictions),'unaccounted cases')
    for k in sorted(predictions):
        commitments.update((json.dumps([k,evidence[k],predictions[k]],separators=(',',':'))+'\n').encode())
    commitments.update(json.dumps(pairs,separators=(',',':')).encode())
    lock = dict(sha256=commitments.hexdigest(),eligible=len(predictions),ties=tied,
                unpaired=unpaired,pairs=len(pairs),organizations=len({a[0] for a,_ in pairs}))
    return lock,pairs,predictions,evidence


def classify(pairs,predictions,evidence,labels):
    def blank():
        return dict(bp_correct=0,tp_correct=0,bp_wrong=0,tp_wrong=0,bp_ambiguous=0,
                    tp_ambiguous=0,both_correct=0,both_wrong=0)
    by_grade = Counter()
    cells = {k:blank() for k in VIEWS}
    ranking = {k:dict(correct=0,reversed=0,tied=0) for k in VIEWS[1:]}
    signed = defaultdict(lambda:Counter())
    for a,b in pairs:
        left,right = labels[a],labels[b]
        reason = ('fp' if FP in (left,right) else 'same_bp' if left==right==BP else
                  'same_tp' if left==right==TP else 'tp_first' if left==TP else 'bp_first')
        by_grade[reason] += 1
        if reason not in ('tp_first','bp_first'):
            continue
        t,bp = (a,b) if left==TP else (b,a)
        check(a[0]==b[0] and labels[t]==TP and labels[bp]==BP,'bad pair')
        for name,x,y in zip(VIEWS,predictions[t],predictions[bp],strict=True):
            c = cells[name]
            c['tp_'+{1:'wrong',2:'correct',3:'ambiguous'}[x]] += 1
            c['bp_'+{1:'correct',2:'wrong',3:'ambiguous'}[y]] += 1
            c['both_correct'] += int(x==2 and y==1)
            c['both_wrong'] += int(x==1 and y==2)
        for name,x,y in zip(VIEWS[1:],evidence[t],evidence[bp],strict=True):
            ranking[name]['correct' if x>y else 'reversed' if x<y else 'tied'] += 1
            signed[a[0]][name] += x-y
    total = by_grade['tp_first']+by_grade['bp_first']
    for group in ranking.values():
        check(sum(group.values())==total,'pair ranking drift')
    counts,exact = (ranking[k] for k in VIEWS[1:])
    c,x = (cells[k] for k in VIEWS[1:])
    # Require improvement over both the identity-free control and the old mask.
    ok = (exact['correct']-exact['reversed']>max(0,counts['correct']-counts['reversed'])
          and x['tp_correct']>cells['context']['tp_correct']
          and x['bp_wrong']<=cells['context']['bp_wrong']
          and x['tp_correct']>=c['tp_correct'] and x['bp_wrong']<=c['bp_wrong'])
    org = Counter()
    for s in signed.values():
        d = s['identity']-s['counts']
        org['better' if d>0 else 'worse' if d<0 else 'equal'] += 1
    return dict(composition=dict(by_grade),mixed=total,mixed_orgs=len(signed),
                relative_orgs=dict(org),ranking=ranking,decisions=cells,passed=ok)


def run(path,write=False):
    organizations,labels = ctx.read(path)
    keys,codes = ctx.extract(organizations)
    train = {k:int(labels[k]==TP) for k in keys if base.sample(k[0])=='fit' and labels[k]!=FP}
    old_lock,_,guards = ctx.forecast(train,keys,codes)
    check(json.loads(ctx.LOCK.read_bytes())==old_lock,'148 drift')
    prepared = {side:prepare(organizations,guards['context'],side) for side in ('control','test')}
    lock = dict(source=base.SHA,old=old_lock['predictions_sha256'],
                code=sha256(Path(__file__).read_bytes().replace(b'\r\n',b'\n')).hexdigest(),
                groups={k:v[0] for k,v in prepared.items()})
    print(json.dumps(lock,sort_keys=True),flush=True)
    if not write:
        check(json.loads(OUTPUT.read_bytes())['lock']==lock,'prediction drift')
    results = {side:classify(*data[1:],labels) for side,data in prepared.items()}
    out = dict(lock=lock,results=results,passed=all(g['passed'] for g in results.values()),
               phase_validation=None,task_purpose_validation=None)
    text = json.dumps(out,indent=2,sort_keys=True)+'\n'
    if write:
        with OUTPUT.open('x',encoding='utf-8',newline='\n') as f:
            f.write(text)
    check(OUTPUT.read_text(encoding='utf-8')==text,'score drift')
    print(sha256(text.encode()).hexdigest())


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']),'wrong arguments')
    run(Path(sys.argv[1]),bool(sys.argv[2:]))
