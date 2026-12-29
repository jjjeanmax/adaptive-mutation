"""Join the compiled ablation to both old and R08B references after sealing."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture334c as c
from capture334 import cap, check, digest
from score334 import metadata, count


def older(rows,old):
    totals = defaultdict(Counter)
    for path in c.ZIPS:
        name = Path(path).stem
        records = json.loads(zlib.decompress((old/path).read_bytes()))
        saved = rows.pop(name)
        check(len(saved)==len(records))
        for j,r in enumerate(records):
            ref = r['rows']
            labels = [x[6] for x in ref]
            full = len(set(labels))==6
            test = r['split'] in ('test','held_out_test')
            methods = saved[str(j)]
            passed = {}
            for key,packet in methods.items():
                answer = cap.unpack(packet)
                check(len(answer)==len(labels) and 1<=min(answer)<=max(answer)<=63)
                bins = defaultdict(Counter)
                for q,v,x in zip(labels,answer,ref):
                    t = bins[q]
                    t['n']+=1
                    t['ok']+=int(v==1<<q)
                    t['ex']+=int(not v&(1<<q))
                    if x[5]=='legit':
                        t['legit']+=1
                        t['legit_ex']+=int(not v&1)
                passed[key] = all(t['ok']*5>=4*t['n'] and t['ex']*20<=t['n'] for t in bins.values())
                dst = totals[name+'/'+key]
                for t in bins.values():
                    dst.update(t)
            for key,ok in passed.items():
                dst = totals[name+'/'+key]
                for g,cond in [('present',True),('full',full),('test',full and test)]:
                    if cond:
                        dst[g]+=1
                        dst[g+'_passed']+=int(ok)
                        dst[g+'_lost']+=int(not ok and passed['physical/all'])
                        dst[g+'_gained']+=int(ok and not passed['physical/all'])
    return totals


def score(root,old,directory):
    archive = directory/'forecasts334c.json'
    seal = json.loads((HERE/'seal334c.json').read_bytes())
    check(digest(archive)==seal['forecasts'] and seal['code']==c.pins(directory,old))
    cap.audit.provenance(root)
    rows = json.loads(archive.read_bytes())
    prior = json.loads((directory/'forecasts334b.json').read_bytes())
    previous = older(rows,old)
    out = defaultdict(lambda:defaultdict(Counter))
    gate = defaultdict(lambda:defaultdict(list))
    for i,(ref,edges,_,views) in enumerate(metadata(root)):
        packet = rows.pop(str(i))
        frozen = prior.pop(str(i))
        check(packet.keys()==frozen.keys())
        for key,methods in packet.items():
            ds,*rest = key.split('/')
            condition = ('loss'+ds if rest else 'base' if ds=='base' else 'clean')
            lo,hi,before = frozen[key]
            group = rest[0] if rest else ds
            prev = cap.unpack(before[0])
            for method,packet_a in methods.items():
                ans = cap.unpack(packet_a)
                base = cap.unpack(packet['/'.join(['base',*rest])][method])
                check(ans[:lo]==base[:lo])
                for view,labels in views.items():
                    head = f'{condition}/{view}/{method.split("/")[0]}'
                    tab = out[head+'/all']
                    num,passed = count(tab,ref,labels,edges,ans,prev,0,len(ref))
                    if ds!='base':
                        count(out[head+'/in'],ref,labels,edges,ans,prev,lo,hi)
                        out[head+'/all']['drift']['after']+=sum(a!=b for a,b in zip(ans[hi:],base[hi:]))
                    if i in cap.FULL:
                        check(num==6)
                        gate[head][group].append(passed)
                        tab['six']['eligible']+=1
                        tab['six']['passed']+=int(passed)
    check(not rows and not prior and len(gate)==36)
    gates = {}
    for k,groups in gate.items():
        name = k.split('/')[0]
        check(len(groups)==(49 if name.startswith('loss') else 45 if name=='clean' else 1))
        check(all(len(x)==(8 if name.startswith('loss') else 4) for x in groups.values()))
        gates[k] = dict(passed=sum(map(all,groups.values())),n=len(groups))
    return dict(older=previous,counts=out,gates=gates)


if __name__=='__main__':
    root,old,directory = map(Path,sys.argv[1:4])
    directory = directory.resolve(strict=True)
    check(directory.drive.upper()=='G:')
    report = score(root,old,directory)
    result = json.dumps(report,sort_keys=True,separators=(',',':'))+'\n'
    path = HERE/'scores334c.json'
    if '--write' in sys.argv:
        with path.open('x',encoding='utf8',newline='\n') as f:
            f.write(result)
    check(result==path.read_text('utf8'))
    print(digest(path))
