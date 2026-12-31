"""Only after locking the three live executions, align them with their references."""
from collections import Counter, defaultdict

import break424
import pair423
import randomization424
import score423
from score423 import check, require, inside, BOUND, prev, shared


def firsts(line, stop):
    first = {}
    for i,call in enumerate(line):
        if call.sent < stop:
            first.setdefault(call.idx, i)
    return first


def pair(rows, name):
    return {'1': rows[name[0]], '0': rows[name[1]]}


def agreements(row, lines, diagnostics, audits, left, out):
    """Align the same transitions of left with both comparisons, once."""
    names = ('AB','AT') if left=='A' else ('TA','TB')
    first = firsts(lines[left], row['stop'])
    answers = {}
    for j,(start,q,_) in enumerate(row['truth']):
        if not j or start>=row['stop']:
            continue
        i = first.get(j)
        twins = {}
        for name in names:
            count = diagnostics[name]['common']
            twins[name] = lines[name[1]][i] if i is not None and i < count else None
        a,b = [twins[k] is not None for k in names]
        group = out[f'control/{left}/q{q}']
        group.update(n=1,first=int(a),second=int(b),both=int(a and b),
                     first_only=int(a and not b),second_only=int(b and not a),
                     neither=int(not a and not b),absent=int(i is None))
        answers[j] = (lines[left][i] if i is not None else None, twins)
    for k in range(6):
        group = out.get(f'control/{left}/q{k}',{})
        for name,key in zip(names,('first','second')):
            record = audits[name].get(f'match/q{k}',{})
            require(group.get('n',0)==record.get('n',0))
            require(group.get(key,0)==record.get('common',0))
            require(group.get('absent',0)==record.get('no_request',0))
    return answers


def compare(d,l,c,rows,source,table):
    out = defaultdict(Counter)
    lines = {k:check(row,(source,table) if k=='T' else None)[1] for k,row in rows.items()}
    audits = {}
    diagnostics = {}
    for name in ('AB','AT','TA','TB'):
        mapped = pair(rows,name)
        audits[name] = pair423.audit(mapped)
        diagnostics[name] = break424.audit(mapped['1'],mapped['0'])
        for key,v in audits[name].items():
            out[name+'/'+key].update(v)
    # Independent negative control and the original 423 checks, for each twin.
    ref = {k:score423.compare(0,d,l,c,pair(rows,k),source,table,defaultdict(list))
           for k in ('TA','TB')}
    for k,entry in ref['TA'].items():
        if k.startswith(('plus/effect','routine/')):
            require(entry==ref['TB'][k])
            out[k].update(entry)
    agreements(rows['A'], lines, diagnostics, audits,'A',out)
    row = rows['T']
    contacts = agreements(row,lines,diagnostics,audits,'T',out)
    variant = prev.requests(row,True,defaultdict(Counter))
    signals = prev.pauses(row,d,defaultdict(Counter))
    pending = score423.candidates(row,d,defaultdict(Counter),defaultdict(list))
    arrived = {x[2]:row['readings'][x[0]][2] for job in row['jobs'][1] for x in job['calls']}
    for j,(event,twins) in contacts.items():
        start,q,_ = row['truth'][j]
        end = min(start+BOUND,inside(row,j))
        for k,postfix in enumerate(('','_loss')):
            e = event
            if e is not None:
                stamp = min(e.ready,arrived[e.sent])
                e = e._replace(placed=stamp,estimates=variant[e.sent][1][k])
            default = signals[j].get((k,1,0))
            baseline = None
            for arm in ('base','effect'):
                tag = arm+postfix
                cue = default
                if arm=='effect':
                    added = pending[j].get((tag,0))
                    if added and (not cue or added[0]<cue[0]):
                        cue = added
                scored = [shared.evaluate(e,twins[p],q,end,row['origin'],
                          rows[p[1]]['origin'],1,cue) for p in ('TA','TB')]
                a,b = [v['strict'] for v in scored]
                same = ('n','exact','own','missing','early','excluded','timely_excluded')
                v,w = scored
                require(all(v[z]==w[z] for z in same))
                joint = int(a and b)
                result = {z:v[z] for z in same}
                result.update(first=a,second=b,both=joint,first_only=a-joint,
                              second_only=b-joint,neither=int(not(a or b)))
                if baseline is None:
                    baseline = result.copy()
                result.update(gained=int(joint>baseline['both']),lost=int(joint<baseline['both']),
                              new_excl=int(v['excluded']>baseline['excluded']))
                out[f'{tag}/q{q}'].update(result)
    for k in ('base','effect','base_loss','effect_loss'):
        for q in range(6):
            key = f'{k}/q{q}'
            for replica,field in (('TA','first'),('TB','second')):
                expected = ref[replica].get(key)
                require(bool(expected)==(key in out))
                if expected:
                    require(all(out[key][z]==expected[z] for z in same))
                    require(out[key][field]==expected['strict'])
    return dict(out),diagnostics


def score(records,source,table):
    totals = defaultdict(lambda:defaultdict(Counter))
    blocks,deltas = [],[]
    for r,d,l,c,order,rows in records:
        require(''.join(rows)==order and set(order)==set('TAB'))
        counts,diagnostics = compare(d,l,c,rows,source,table)
        delta = sum(v['first']-v['second'] for k,v in counts.items() if k.startswith('control/A/'))
        deltas.append(delta)
        for key,stats in counts.items():
            for group in ('all',('static','mutated')[c],('short','long')[d]):
                totals[group][key].update(stats)
        blocks.append(dict(replicate=r,dwell=d,level=l,change=c,order=order,
                           counts=counts,breaks=diagnostics,delta=delta))
    return dict(blocks=blocks,totals=totals,randomization=randomization424.exact(deltas))
