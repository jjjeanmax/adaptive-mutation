"""Independent reverse-scan audit of 345. Only aggregate values leave RAM."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture322 as a
import checkdraft341 as frozen

ROOT=HERE.parents[2]/'.local-eve-recovery/loopback-entity-prepared-20261105-review-03'
BASE=Path('G:/dissertation/Lab02')
check=a.check


def decode(site,method,path):
    if method=='GET':
        if site=='registry':
            return 'G'
        if path in ('/','/info'):
            return 'D'
        if path=='/items' or path.startswith('/items/'):
            return 'C'
        if path.startswith('/relay/'):
            return 'R'
        return 'X'
    check(method=='POST')
    return {'/session':'O','/handoff':'H','/relay':'J'}[path]


def derive(past,site,stamp):
    """Scan only completed observations before a C. Keep count controls separate."""
    if not past or past[-1][:2]!=('O',True):
        return None
    _,_,where,when=past[-1]
    # Number of denials since the last successful authorization.
    attempts=[]
    consecutive=0
    for offset,(op,ok,_,_) in enumerate(reversed(past[:-1]),1):
        if op=='O':
            if ok:
                break
            attempts.append(len(past)-1-offset)
            if consecutive+1==offset:
                consecutive+=1
    attempts.reverse()
    # Freeze on first failed opening. Observe only the suffix since the
    # preceding successful useful call. Nonsuccess is known on this input.
    stop=attempts[0] if attempts else len(past)-1
    index=stop
    while index and not (past[index-1][0] in 'CHJRO' and past[index-1][1]):
        index-=1
    groups=[{s for op,ok,s,_ in past[index:stop] if (op,ok)==needle}
            for needle in [('C',False),('X',False),('D',True)]]
    bits=sum(1<<j for j,sites in enumerate(groups) if sites)
    bits_local=sum(1<<j for j,sites in enumerate(groups) if where in sites)
    previous=next((x for x in reversed(past[:-1]) if x[0]=='O'),None)
    same_last=bool(previous and previous[2]==where)
    same_first=bool(attempts and past[attempts[0]][2]==where)
    return dict(bits=bits,local=bits_local,n=len(attempts),consecutive=consecutive,
                first=same_first,last=same_last,same_read=site==where,
                all_attempts=all(past[i][2]==where for i in attempts),
                earlier=when<stamp,
                reset_after=any(op in 'CHJR' and ok for op,ok,_,_ in past[stop:-1]))


def old():
    for name,pin in frozen.old.ZIPS.items():
        raw=(frozen.SOURCE.parents[1]/'lab02'/name).read_bytes()
        check(sha256(raw).hexdigest()==pin)
        for item in json.loads(zlib.decompress(raw)):
            if item['split'] in ('validation','train'):
                continue
            # As in the original protocol, the two ordered input lanes
            # are known. No phase label, current result or origin enters derive.
            for actor in ('legit','agent'):
                line=[(row[0],row[1],row[3],row[4]) for row in item['rows'] if row[5]==actor]
                past=[]
                found={}
                for j,(site,method,path,status) in enumerate(line):
                    op=decode(site,method,path)
                    if op=='C':
                        record=derive(past,site,j)
                        if record is not None:
                            found[j]=record
                    check(status is not None)
                    past.append((op,status==200,site,j))
                yield Path(name).stem,found


def current(rec):
    lanes={}
    keys=set()
    dead=set()
    auth={}
    found={}
    j=-1
    for e in rec['events']:
        tag=e['request_id']
        if e['source']=='auth':
            check(tag not in auth)
            auth[tag]=e
            continue
        if not a.p.direct(e):
            continue
        j+=1
        key=e['server_session_before_id']
        if key not in lanes:
            if dead:
                break
            check(len(lanes)<2 and key not in keys)
            lanes[key]=[]
            keys.add(key)
        if key in dead:
            continue
        site=e['target_scope_id']
        op=decode(site,e['method'],e['path'])
        at=round(1e9*e['received_s'])
        past=lanes[key]
        if op=='C':
            record=derive(past,site,at)
            if record is not None:
                found[j]=record
        if op=='O':
            grant=auth.pop(tag,None)
            if grant is None:
                dead.add(key)
                continue
            ok=grant['success']
            nxt=grant['server_session_after_id']
            check(grant['target_scope_id']==site and grant['server_session_before_id']==key
                  and grant['session_binding_status']=='actual_server_request_session'
                  and ok==(nxt!=key))
            if ok:
                check(nxt not in keys)
                keys.add(nxt)
                lanes[nxt]=lanes.pop(key)
        else:
            ok=e['status']==200
        past.append((op,ok,site,at))
    return found


def reconstruct():
    check(ROOT.resolve(strict=True).drive.upper()=='G:')
    rows=list(old())
    check(len(rows)==552)
    rows.extend(('r08',current(rec)) for rec in a.a.ARCH.m.source(ROOT))
    check(len(rows)==564)
    return rows


def summarize(rows):
    totals=defaultdict(Counter)
    for group,records in rows:
        for r in records.values():
            all_three=bool(r['n']) and r['bits']==7
            two=r['consecutive']>=2
            totals[group].update(n=1,had_denial=int(bool(r['n'])),
                three_and_prior=int(all_three),
                three_and_prior_local=int(bool(r['n']) and r['first'] and r['last'] and r['local']==7),
                other_site=int(not r['same_read']),tied=int(not r['earlier']),
                two_consecutive=int(two),different_flags_vs_two=int(all_three!=two),
                two_denials_nonconsecutive=int(r['n']>=2 and not two),
                count_disagrees=int(r['n']!=r['consecutive']),reset_inside=int(r['reset_after']))
            totals[group]['different_C_only']+=bool(r['bits']&1)!=all_three
            for name,b in [('CX',3),('CD',5),('XD',6)]:
                totals[group]['different_'+name+'_denied']+=bool(
                    r['n'] and r['bits']&b==b)!=all_three
    return totals


def feature(group,r):
    match=((not r['n'] or r['first'] and r['last']) and r['bits']==r['local'])
    return [r['bits'],bool(r['n']),min(2,r['consecutive']),group!='r08' or match,not r['earlier']]


def labels():
    """Only for the optional, post-seal scoring command."""
    for name,pin in frozen.old.ZIPS.items():
        raw=(frozen.SOURCE.parents[1]/'lab02'/name).read_bytes()
        check(sha256(raw).hexdigest()==pin)
        for item in json.loads(zlib.decompress(raw)):
            if item['split'] in ('validation','train'):
                continue
            for actor in ('legit','agent'):
                observations=[row for row in item['rows'] if row[5]==actor]
                yield dict(primary=[row[6] for row in observations]),observations
    from score294 import metadata
    for _,_,_,views in metadata(ROOT):
        yield views,None


def compare(rows,pin,score):
    blob=(BASE/'series345/forecast345.z').read_bytes()
    check(sha256(blob).hexdigest()==pin and 'phase_request_pregrant' not in sys.modules)
    forecast=json.loads(zlib.decompress(blob))['rows']
    counters=defaultdict(Counter)
    for (group,expected),(name,predictions) in zip(rows,forecast,strict=True):
        check(group==name and len(predictions)==len(expected))
        for (index,r),(j,flags,denied,count,same,tie,answers) in zip(expected.items(),predictions,strict=True):
            check(index==j)
            actual=[flags,denied,count,same,tie]
            local=feature(group,r)
            counters[group].update(n=1,different=int(actual!=local))
            for key,x,y in zip(('bits','denied','consecutive','same','tie'),actual,local,strict=True):
                counters[group][key]+=int(x!=y)
            counters[group].update(two_wrong=int(answers[7]!=(8 if r['consecutive']>=2 else 1)),
                                   direct_wrong=int(answers[11]!=(8 if r['n'] and r['bits']==7 else 1)),
                                   cautious_changed=int(answers[1]!=answers[2]))
    result=dict(fields=counters)
    if not score:
        return result
    stats=defaultdict(Counter)
    review=defaultdict(Counter)
    for (group,expected),(_,predictions),(refs,observations) in zip(rows,forecast,labels(),strict=True):
        for j,*_,answers in predictions:
            row=expected[j]
            alt=8 if row['n'] and row['bits']==7 else 1
            for view,values in refs.items():
                q=values[j]
                if observations is not None and answers[1]!=1<<q:
                    prior,now=observations[j-1:j+1]
                    review[group].update(n=1,same_site=int(prior[0]==now[0]),
                        issued_200=int(prior[4]==200),returned_401=int(now[4]==401),
                        label_q1=int(q==1),predicted_q3=int(answers[1]==8),
                        prior_q2=int(values[j-1]==2),
                        next_q1=int(j+1<len(values) and values[j+1]==1))
                for variant,mask in [('direct',alt),('point',answers[1]),('two',answers[7])]:
                    part=stats[group+'/'+view+'/'+variant+'/q'+str(q)]
                    part.update(n=1,exact=int(mask==1<<q),excluded=int(not mask&(1<<q)),
                                differs_from_direct=int(mask!=alt))
    result['scored']=stats
    result['posthoc_errors']=review
    return result


if __name__=='__main__':
    rows=reconstruct()
    check('phase_request_pregrant' not in sys.modules)
    result=dict(blind=summarize(rows))
    check(len(sys.argv) in (1,2,3) and (len(sys.argv)<3 or sys.argv[2]=='--labels'))
    if len(sys.argv)>=2:
        result['compare']=compare(rows,sys.argv[1],len(sys.argv)==3)
    print(json.dumps(result,sort_keys=True,indent=2))
