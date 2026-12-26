"""Passive identifiability of the 176b saved answers. No model evaluation."""
from collections import Counter,defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
from typing import NamedTuple

import border174
from capture168t import c
from phase_request_series import advance
from score168 import matching, reference

HERE = Path(__file__).resolve().parent
PINS = {'sealed176b':'264138917ecadc9d4341c6d2fff92df4fd2360332dada2df808ce7343921824f',
        'sealed176':'a126d4dfb5763db5ce78e2e236d987e8b67376546d5a41386e48b3c7ee6483c8'}
MODES = ('single','bursts')
DEPTH = 7
VIEWS = ('m0','m1','s1','o1','s2','o2','o3','o7','h3','h7')


def check(ok):
    if not ok:
        raise ValueError('inconsistent passive context audit')


def frozen(name):
    data = (HERE/(name+'.json')).read_bytes().replace(b'\r\n',b'\n')
    check(sha256(data).hexdigest()==PINS[name])
    return json.loads(data)


class Event(NamedTuple):
    method: str
    service: int
    obj: int | None
    bit: bool | None


class Input(NamedTuple):
    query: object
    token: Event


class Window(NamedTuple):
    past: tuple = ()
    last: tuple = ()

    def append(self,item):
        row = item.token
        last = self.last if row.obj is None else (*self.last[-1:],(row.service,row.obj))
        return Window((*self.past[-(DEPTH-1):],row),last)


def incoming(method,service,obj,lost,states):
    # The sensor computes only one equality bit before removing the object.
    if not lost:
        return Event(method,service,obj,None)
    repeated = any((service,obj) in state.last for state in states)
    return Event(method,service,None,repeated)


def code(rows,kind):
    # For m/s/o retain the historical gap as in 176b. h additionally remembers
    # hints from earlier partial calls, as an upper-information diagnostic.
    services,objects = {},{}
    out = []
    for i,r in enumerate(rows):
        if r.obj is None and i+1<len(rows) and kind!='h':
            out.append(None)
            continue
        token = (r.method,)
        if kind!='m':
            token += (services.setdefault(r.service,len(services)),)
        if kind in ('o','h'):
            obj = None if r.obj is None else objects.setdefault((r.service,r.obj),len(objects))
            token += (obj,r.bit)
        out.append(token)
    return tuple(out)


def projection(states,current):
    return {view:frozenset(code((*s.past,current)[-int(view[1:])-1:],view[0])
                             for s in states) for view in VIEWS}


def prefixes(groups,lost):
    paths,retired = {},set()
    last,observations = -1,{}
    for t,batch in groups:
        check(t>last)
        last = t
        pending,targets = defaultdict(list),set()
        for j,call,link in batch:
            q = call.query
            key = q.before
            check(key not in retired and j not in observations)
            states = paths.get(key,(Window(),))
            now = incoming(q.method,call.service,q.resource,j in lost,states)
            observations[j] = projection(states,now),now.bit
            pending[key].append((Input(q,now),link))
        # The current link, response, and order of peers cannot influence issuance.
        for key,pairs in pending.items():
            for item,link in pairs:
                check(item.query.request==link.request)
                if link.after!=key:
                    check(link.after not in targets|retired and link.after not in paths)
                    targets.add(link.after)
        for key in pending.keys()-targets:
            states = paths.pop(key,(Window(),))
            while key in pending:
                records = pending.pop(key)
                check(len(records)<=2)
                result = advance(states,tuple(records))
                check(result is not None)
                nxt,states = result
                if nxt==key:
                    break
                retired.add(key)
                key = nxt
            paths[key] = states
        check(not pending)
    check(set(observations)==set(range(len(observations))))
    return observations


def overlap(a,b):
    return 'equal' if a==b else 'disjoint' if a.isdisjoint(b) else 'partial'


def extract(root):
    files = sorted((root/'private_runs').glob('*.json'))
    check(len(files)==12 and sha256(b''.join(sha256(p.read_bytes()).digest() for p in files)).hexdigest()==border174.ARCHIVE)
    sealed,prior = (frozen(name) for name in PINS)
    check(sealed['parent']==PINS['sealed176'] and len(sealed['entries'])==24)
    result = defaultdict(list)
    for i,rec in enumerate(c.model.b.m.source(root)):
        groups = c.r.batches(c.model.b.m.incoming(rec))
        for mode in MODES:
            n,*trace = sealed['entries'][f'{i}/{mode}']
            vals = dict(zip(sealed['names'],c.recover(trace,7),strict=True))
            m,*parent = prior['entries'][f'r08b/{i}'][1][mode]
            older = dict(zip(prior['names'],c.recover(parent,8),strict=True))
            lost = {j for j,v in enumerate(c.r.losses(len(vals['base']),mode,i)) if v}
            check(n==m==len(lost) and vals['base']==older['base'])
            check(all(v==vals['both'][j] or v.bit_count()>1 and vals['both'][j]==63
                      for j,v in enumerate(older['both'])))
            views = prefixes(groups,lost)
            check(len(views)==len(vals['base']))
            vals['observed'] = older['observed']
            for j in views:
                changed = vals['repeat'][j]!=vals['base'][j]
                if changed:
                    check(j in lost and vals['base'][j]==63 and
                          vals['observed'][j]==vals['repeat'][j] and vals['repeat'][j].bit_count()==1)
            refs = reference(rec)
            check(len(refs)==len(views))
            inner = [r[3]=='interior' for r in border174.records(rec)]
            check(len(inner)==len(refs))
            result[mode].append((views,vals,refs,list(matching(refs,False)),rec['family'],inner))
    return result

def trial(runs):
    check(len(runs)==12 and sorted(Counter(row[4] for row in runs).values())==[2]*6)
    # No family or label has been used while constructing a prefix.
    comparisons,scores,failures = (defaultdict(Counter) for _ in range(3))
    right_side,examples,signatures = [],[],[]
    all_pairs = 0
    for v,d,refs,matches,family,inner in runs:
        all_pairs += len(matches)
        for q,a,b in matches:
            if q!=2:
                continue
            check(refs[a][3]==0 and refs[b][3]==q and refs[b][4]==1 and refs[b][5])
            right_side.append((len(examples)+b,family))
            for name in VIEWS:
                cmp = overlap(v[a][0][name],v[b][0][name])
                comparisons[name][cmp] += 1
            for key in ('base','both','repeat','inverted','observed'):
                left,right = d[key][a],d[key][b]
                scores[key].update(left_right=int(left==1),right_right=int(right==4),
                                   both_right=int(left==1 and right==4))
                scores[key]['q2_mask_'+str(right)] += 1
        for j,r in enumerate(refs):
            q,old = r[3:5]
            bit = v[j][1]
            value,baseline,both,actual = (d[k][j] for k in ('repeat','base','both','observed'))
            extra = both!=value
            if extra:
                check(both==63 and value==actual and bit is not None)
            changed = value!=baseline and not value&(1<<q)
            examples.append((q,family,inner[j],value,changed,extra))
            signatures.append(v[j][0])
            if not changed:
                continue
            check(baseline==63 and value==actual and bit is not None)
            tag = 'bit' if extra else 'both'
            cell = failures[f'{tag}/q{q}/as_q{value.bit_length()-1}']
            cell.update(n=1,tied=int(r[5]),prior=int(r[5] and value==1<<old),
                        interior=int(inner[j]),repeated=int(bit),inverted_all=int(d['inverted'][j]==63),
                        first_strict_in_phase=int(not r[5] and not any(
                            x[7]==r[7] and x[2]==r[2] and not x[5] and x[0]<r[0] for x in refs[:j])))
    check(len(examples)==6088 and len(right_side)==24 and all_pairs==328)
    evidence,changed_detail = defaultdict(Counter),defaultdict(Counter)
    for name in VIEWS:
        index = defaultdict(list)
        for j,entry in enumerate(signatures):
            index[entry[name]].append(j)
        mixed1,mixed0,affected = set(),set(),set()
        for b,family in right_side:
            matched = index[signatures[b][name]]
            other = [k for k in matched if examples[k][1]!=family]
            counts = Counter(examples[k][0] for k in other)
            cell = evidence[name]
            cell.update(matched_other=int(bool(other)),q0_other=int(bool(counts[0])),
                        q1_other=int(bool(counts[1])),q2_other=int(bool(counts[2])),
                        q1_plurality_other=int(counts[1]>max(counts[q] for q in (0,2,3,4,5))),
                        q2_plurality_other=int(counts[2]>max(counts[q] for q in (0,1,3,4,5))))
            for q in (1,2):
                valid = [k for k in other if examples[k][0]==q and examples[k][2]]
                cell[f'q{q}_interior_other'] += int(bool(valid))
                cell[f'q{q}_correct_interior_other'] += int(any(examples[k][3]==1<<q for k in valid))
            for k in matched:
                q,_,inside,value,_,_ = examples[k]
                if not inside or value!=1<<q:
                    continue
                if q==1:
                    mixed1.add(k)
                if q==0:
                    mixed0.add(k)
                if q!=2:
                    affected.add(k)
        evidence[name].update(affected_right_q1=len(mixed1),affected_right_q0=len(mixed0),
                              affected_all_right=len(affected))
        for j,(q,family,_,value,failed,extra) in enumerate(examples):
            if not failed:
                continue
            matched = index[signatures[j][name]]
            other = [k for k in matched if examples[k][1]!=family]
            row = changed_detail[name+('/bit' if extra else '/both')]
            row.update(n=1,other_family=int(bool(other)),
                       true_other=int(any(examples[k][0]==q for k in other)),
                       predicted_other=int(any(1<<examples[k][0]==value for k in other)),
                       correct_prediction_inner_other=int(any(
                           1<<examples[k][0]==examples[k][3]==value and examples[k][2] for k in other)))
    return dict(pairs_scores=scores,pairs_overlap=comparisons,other_families=evidence,
                new_exclusions=failures,exclusion_overlap=changed_detail)


def measure(root):
    data = extract(root)
    return dict(pins=PINS,archive=border174.ARCHIVE,
                results={key:trial(data[key]) for key in MODES},
                new_forecasts=False,receipt_evaluation=None,corporate_validation=None)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    text = json.dumps(measure(Path(sys.argv[1])),indent=2,sort_keys=True)+'\n'
    path = HERE/'prefix177.json'
    if sys.argv[2:]:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            f.write(text)
    check(path.read_text(encoding='utf-8')==text)
    print(sha256(text.encode()).hexdigest())
