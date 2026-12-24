"""Independent, read-only replay of the free-running four-block design (FREE118)."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
from pathlib import Path
import argparse
import json

from verify_calls118 import (ROLES, WIDTHS, TTL, require, fields, array, number, identifier,
                             products, object_fields)


RULES=('full','early')
DIMENSIONS=('width','role','onset','pause','lost')
LEVELS=(WIDTHS,ROLES,(1,4),(0,1),(0,1,4))
REPS=15
TARGET=Path(__file__).with_name('free118_result.json')


def possibilities(width,received):
    """Enumerate explanations of just the product messages in this prefix."""
    return [q for q in ROLES if any(
        all(products(width,q if i>=start else 0)==values for i,values in received)
        for start in range(1,5))]


def validate(row):
    fields(row,'call width role onset pause lost begin finish blocks reads')
    identifier(row['call'])
    key=tuple(number(row[k]) for k in DIMENSIONS)
    require(all(v in allowed for v,allowed in zip(key,LEVELS,strict=True)),'design')
    width,role,onset,_,lost=key
    begin,finish=number(row['begin']),number(row['finish'])
    blocks,reads=row['blocks'],row['reads']
    array(blocks,4)
    array(reads,4-int(lost!=0))
    previous=begin
    sent=[]
    for i,block in enumerate(blocks,1):
        fields(block,'i products computed flushed')
        require(number(block['i'])==i,'block sequence')
        require(block['products']==products(width,role if i>=onset else 0),'products')
        computed=number(block['computed'])
        require(previous<=computed,'computation clock')
        if i==lost:
            require(block['flushed'] is None,'loss')
            previous=computed
        else:
            previous=number(block['flushed'])
            require(computed<=previous,'write clock')
            sent.append(block)
    require(previous<=finish,'finish clock')
    prefix=[]
    issued=received=begin
    for block,view in zip(sent,reads,strict=True):
        fields(view,'i seen issued received full early')
        require(number(view['i'])==block['i'],'read sequence')
        seen=number(view['seen'])
        require(seen>=max(block['computed'],issued),'observer clock')
        issued=number(view['issued'])
        require(issued>=seen,'issue clock')
        require(number(view['received'])>=max(issued,received),'coordinator clock')
        received=view['received']
        # A writer can return from a flush after the observer sees the bytes.
        prefix.append((view['i'],block['products']))
        possible=possibilities(width,prefix)
        for rule in RULES:
            expected=possible if rule=='early' or len(prefix)==4 else list(ROLES)
            require(view[rule]==expected and all(type(q) is int for q in view[rule]),
                    rule+' mismatch')
    return key


def outcome(row,rule):
    """First correct singleton per call. Strict open upper endpoints, even at ties."""
    reads=row['reads']
    begin=row['begin']
    computed=row['blocks'][3]['computed']
    flush=max(b['flushed'] for b in row['blocks'] if b['flushed'] is not None)
    truth=row['role']
    first=next((x for x in reads if x[rule]==[truth]),None)
    result=Counter(n=1,excluded=int(any(truth not in x[rule] for x in reads)),
                   final=int(reads[-1][rule]==[truth]),ambiguous=int(len(reads[-1][rule])>1),
                   timely=0,before_computed=0,before_flush=0,before_finish=0,
                   before_deadline=0,timely_flush=0,timely_finish=0)
    if first is not None:
        t=first['received']
        in_time=t<begin+TTL
        result.update(before_deadline=int(in_time),before_computed=int(t<computed),
                      before_flush=int(t<flush),before_finish=int(t<row['finish']),
                      timely=int(in_time and t<computed),timely_flush=int(in_time and t<flush),
                      timely_finish=int(in_time and t<row['finish']))
    return result,first


def describe(values):
    seq=sorted(values)
    n=len(seq)
    return dict(n=n,min=seq[0],central=[seq[(n-1)//2],seq[n//2]],
                p95=seq[(95*n-1)//100],max=seq[-1])


def labels(row):
    yield 'all'
    for k in DIMENSIONS:
        yield k+'='+str(row[k])
    yield '/'.join(k+'='+str(row[k]) for k in ('pause','onset','role','lost'))


def report(total):
    return dict(total,passed_80pct=5*total['timely']>=4*total['n'],
                passed_5pct=20*total['excluded']<=total['n'])


def audit(path):
    digest=sha256()
    design=Counter()
    calls=set()
    totals=defaultdict(lambda:{rule:Counter() for rule in RULES})
    timings=defaultdict(lambda:defaultdict(list))
    appeared={rule:Counter() for rule in RULES}
    read_count=0
    with Path(path).open('rb') as src:
        for i,line in enumerate(src,1):
            try:
                require(line.strip(),'blank line')
                row=json.loads(line.decode('utf8'),object_pairs_hook=object_fields)
                key=validate(row)
                require(row['call'] not in calls,'repeated call')
                require(design[key]<REPS,'repeated cell')
            except (ValueError,TypeError,KeyError,RecursionError) as err:
                raise ValueError(f'line {i}: {err}') from err
            calls.add(row['call'])
            design[key]+=1
            digest.update(line)
            read_count+=len(row['reads'])
            begin=row['begin']
            computed=row['blocks'][-1]['computed']
            clocks=(timings['all'],timings['pause='+str(row['pause'])])
            for group in clocks:
                group['computed4_from_begin'].append(computed-begin)
                group['finish_from_begin'].append(row['finish']-begin)
                group['finish_after_computed4'].append(row['finish']-computed)
                for read in row['reads']:
                    origin=row['blocks'][read['i']-1]['computed']
                    group['computed_to_seen'].append(read['seen']-origin)
                    group['seen_to_issue'].append(read['issued']-read['seen'])
                    group['issue_to_receipt'].append(read['received']-read['issued'])
                    group['computed_to_receipt'].append(read['received']-origin)
            for rule in RULES:
                metrics,first=outcome(row,rule)
                for label in labels(row):
                    totals[label][rule].update(metrics)
                appeared[rule][str(first['i']) if first else 'none']+=1
                if first:
                    for group in clocks:
                        group[rule+'_first_hit_from_begin'].append(first['received']-begin)
                        group[rule+'_first_hit_minus_computed4'].append(first['received']-computed)
                        group[rule+'_first_hit_minus_finish'].append(first['received']-row['finish'])
    require(design==Counter({k:REPS for k in product(*LEVELS)}) and
            len(calls)==1620 and read_count==5400,'incomplete design')
    return dict(sha256=digest.hexdigest(),calls=len(calls),blocks=4*len(calls),
                messages=read_count,answers=2*read_count,cells=len(design),
                first_hit_block=appeared,
                groups={k:{rule:report(data[rule]) for rule in RULES} for k,data in totals.items()},
                latency_ns={k:{metric:describe(v) for metric,v in data.items()}
                            for k,data in timings.items()})


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source',type=Path)
    parser.add_argument('--write',action='store_true')
    args=parser.parse_args()
    result=audit(args.source)
    if args.write:
        with TARGET.open('x',encoding='utf-8',newline='\n') as dst:
            json.dump(result,dst,indent=1,sort_keys=True,allow_nan=False)
            dst.write('\n')
    else:
        require(result==json.loads(TARGET.read_bytes(),object_pairs_hook=object_fields),
                'summary changed')
    print(result['sha256'],result['calls'],result['groups']['all'])


if __name__=='__main__':
    main()
