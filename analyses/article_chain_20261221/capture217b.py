"""Reproduce the 217B comparison. Only aggregates and commitments leave RAM."""
from collections import Counter, defaultdict
import csv
from hashlib import file_digest, sha256
import json
from operator import itemgetter
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
sys.path[:0] = [str(LAB), str(HERE/'outside_outcomes'/'soc65')]
from guide import check, stamp_of, BP, TP, FP
from phase_case_resolution import ResolvedHistory

PINS = json.loads((HERE/'sealed208.json').read_bytes())
LOCK = HERE/'sealed217b.json'
DAY = 86400000000
DELAYS = (1, 7)
FIELDS = ('Category','DetectorId','AlertTitle','MitreTechniques','EntityType','EvidenceRole')
ENTITIES = dict(User='AccountObjectId', Machine='DeviceId', MailMessage='NetworkMessageId', File='Sha256')
NAMES = ('outside', 'local', 'objects', 'adaptive')


def pin(path, field):
    with path.open('rb') as f:
        check(file_digest(f, 'sha256').hexdigest()==PINS[field+'_sha256'],'source changed')


def rows(path, *, reference):
    """Select no label or outcome for the target. Preserve all first-time ties."""
    name = 'test' if reference else 'train'
    pin(path, name)
    with path.open(encoding='utf-8-sig', newline='') as f:
        data = csv.reader(f, strict=True)
        header = next(data)
        check(len(header)==len(set(header)), 'duplicate field')
        head = itemgetter(*(header.index(k) for k in ('OrgId','IncidentId','Timestamp')))
        columns = itemgetter(*(header.index(k) for k in FIELDS))
        by_type = {k:header.index(v) for k,v in ENTITIES.items()}
        grade = header.index('IncidentGrade') if reference else None
        for n,row in enumerate(data,1):
            check(len(row)==len(header), 'invalid row')
            org, ref, at = head(row)
            check(org.isdecimal() and ref.isdecimal() and len(at)==24 and at.endswith('Z'), 'key')
            yield ((int(org),int(ref)),at,columns(row),
                   row[grade] if reference else None,by_type,row)
    check(n==(4147992 if reference else 9516837), 'coverage')
    pin(path, name)


def collect(lines, *, included_orgs=None, fillers=None):
    """Intern observations; drop fill values only once the reference is closed."""
    cards, source_orgs, labels, foreign = {}, {}, {}, set()
    ref = included_orgs is None
    blocked = set() if ref else fillers
    atoms = {}
    objects = {}
    for key, stamp, fields, label, indexes, row in lines:
        kind = fields[4]
        if ref:
            if labels.setdefault(key,label)!=label:
                labels[key]=None
            for typ, i in indexes.items():
                if typ == kind or not row[i]:
                    continue
                v = (typ,row[i])
                if v not in blocked and source_orgs.setdefault(v,key[0])!=key[0]:
                    blocked.add(v)
        elif key[0] not in included_orgs:
            foreign.add(key)
            continue
        card = cards.get(key)
        if card is None:
            cards[key] = card = [stamp,stamp,set(),set()]
        if stamp>card[1]:
            card[1]=stamp
        if stamp>card[0]:
            continue
        if stamp<card[0]:
            card[0]=stamp
            card[2].clear()
            card[3].clear()
        card[2].add(atoms.setdefault(fields,fields))
        if kind in indexes and row[indexes[kind]].strip():
            value = (kind,row[indexes[kind]])
            card[3].add(objects.setdefault(value,value))
    pool = {}
    for key,(a,b,fields,ids) in cards.items():
        sig = tuple(sorted(fields))
        cards[key] = (stamp_of(a),stamp_of(b),pool.setdefault(sig,sig),tuple(sorted(ids-blocked)))
    return cards,labels,blocked,len(foreign)


def populations(path, target):
    ref, labels, blocked, _ = collect(rows(path,reference=True))
    orgs = {k[0] for k in ref}
    check(len(ref)==303220 and len(orgs)==4400 and
          Counter(labels.values())=={TP:62540,BP:148215,FP:92465},'reference')
    history = sorted((end,k,sig,obj,labels[k]==TP)
                     for k,(_,end,sig,obj) in ref.items() if labels[k] in (TP,BP))
    keys = set(ref)
    del labels, ref
    print('Reference checked',len(history),flush=True)
    data,_,_,other = collect(rows(target,reference=False),included_orgs=orgs,fillers=blocked)
    check(not keys.intersection(data) and len(data)==723548 and other==7230
          and len({k[0] for k in data})==4054,'target')
    print('Case separation checked',len(data),flush=True)
    return history,data


def predict(history, data, gap):
    """Never use a verdict arriving on the query tick, even across organizations."""
    model = ResolvedHistory()
    out = {}
    j = 0
    for at,k in sorted((card[0],k) for k,card in data.items()):
        while j<len(history) and history[j][0]+gap<at:
            end,old,sig,obj,positive = history[j]
            model.receive(end+gap,old[0],sig,obj,positive)
            j+=1
        _,_,sig,obj = data[k]
        out[k]=model.observe(at,k[0],sig,obj,complete=True)
    return out


def matched(data):
    from itertools import groupby
    cells = defaultdict(list)
    for k,(at,_,sig,obj) in data.items():
        if obj:
            cells[k[0],sig,obj].append((at,k))
    pairs = []
    ties = odds = 0
    for stream in cells.values():
        single = []
        for _,batch in groupby(sorted(stream),key=itemgetter(0)):
            seq = list(batch)
            if len(seq)==1:
                single.append(seq[0][1])
            else:
                ties += len(seq)
        odds += len(single)%2
        pairs.extend(zip(single[::2],single[1::2]))
    check(2*len(pairs)==len({k for p in pairs for k in p}),'pair reuse')
    return sorted(pairs),ties,odds


def update(state,value):
    state.update((json.dumps(value,separators=(',',':'))+'\n').encode())


def freeze(source,target):
    files=(HERE/'PLAN217B.md',Path(__file__),HERE/'sealed208.json',LAB/'phase_case_resolution.py',
           LAB/'phase_case_context.py', HERE/'outside_outcomes'/'soc65'/'guide.py')
    code={p.name:sha256(p.read_bytes().replace(b'\r\n',b'\n')).hexdigest() for p in files}
    history,data=populations(source,target)
    pairs,ties,odds=matched(data)
    grouping=sha256()
    for pair in pairs:
        update(grouping,pair)
    forecasts={}
    commits={}
    for lag in DELAYS:
        series=predict(history,data,lag*DAY)
        state=sha256()
        for k,reply in series.items():
            at,_,sig,obj=data[k]
            update(state,(k,at,sig,obj,reply))
        commits[str(lag)]=state.hexdigest()
        forecasts[lag]=series
        print('Forecast complete',lag,len(series),flush=True)
    lock=dict(code=code,source=PINS['test_sha256'],target=PINS['train_sha256'],
              cases=len(data),orgs=len({k[0] for k in data}),pairs=len(pairs),
              missing_objects=sum(not r[3] for r in data.values()),ties=ties,unpaired=odds,
              matching=grouping.hexdigest(),predictions=commits)
    return lock,pairs,forecasts


def save(name,result,write):
    content=json.dumps(result,sort_keys=True,indent=2)+'\n'
    if write:
        with name.open('x',encoding='utf-8',newline='\n') as f:
            f.write(content)
    check(name.read_text(encoding='utf-8')==content,'replay mismatch')
    print(name.name,sha256(content.encode()).hexdigest(),flush=True)


if __name__=='__main__':
    check(sys.argv[3:] in ([],['--write']),'reference target [--write]')
    save(LOCK,freeze(Path(sys.argv[1]),Path(sys.argv[2]))[0],bool(sys.argv[3:]))
