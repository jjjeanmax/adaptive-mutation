"""Report absolute and paired performance of the logical clock."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture334b as b
from capture334 import cap, check, digest
from score334 import count, metadata


def score(root,directory):
    archive = directory/'forecasts334b.json'
    seal = json.loads((HERE/'seal334b.json').read_bytes())
    check(digest(archive)==seal['forecasts'] and seal['code']==b.pins(directory))
    check(seal['binary']==json.loads((HERE/'seal334.json').read_bytes())['binary'])
    cap.audit.provenance(root)
    rows = json.loads(archive.read_bytes())
    out = defaultdict(lambda:defaultdict(Counter))
    gate = defaultdict(lambda:defaultdict(list))
    for i,(ref,edges,_,views) in enumerate(metadata(root)):
        packet = rows.pop(str(i))
        n = len(ref)
        check(len(packet)==46+(392 if i in cap.FULL else 0))
        for key,(lo,hi,answers) in packet.items():
            ds,*rest = key.split('/')
            condition = ('loss'+ds if rest else 'base' if ds=='base' else 'clean')
            check(0<=lo<hi<=n)
            group = rest[0] if rest else ds
            baseline = packet['/'.join(['base',*rest])][2]
            prev,ans = map(cap.unpack,answers)
            check(len(ans)==len(prev)==n)
            for view,labels in views.items():
                head = f'{condition}/{view}'
                parts = [('all',0,n)]
                if ds!='base':
                    parts += [('in',lo,hi),('before',0,lo),('after',hi,n)]
                    check(ans[:lo]==cap.unpack(baseline[1])[:lo])
                for part,left,right in parts:
                    tab = out[f'{head}/{part}']
                    num,passed = count(tab,ref,labels,edges,ans,prev,left,right)
                    if i in cap.FULL and part=='all':
                        check(num==6)
                        gate[head][group].append(passed)
                        tab['six']['eligible']+=1
                        tab['six']['passed']+=int(passed)
                    if ds!='base':
                        count(out[f'{head}/self/{part}'],ref,labels,edges,ans,
                              cap.unpack(baseline[1]),left,right)
    check(not rows and len(gate)==12)
    gates = {}
    for k,groups in gate.items():
        name = k.split('/')[0]
        check(len(groups)==(49 if name.startswith('loss') else 45 if name=='clean' else 1))
        check(all(len(x)==(8 if name.startswith('loss') else 4) for x in groups.values()))
        gates[k] = dict(passed=sum(map(all,groups.values())),n=len(groups),
                        failed=[g for g,x in groups.items() if not all(x)])
    return dict(counts=out,gates=gates)


if __name__=='__main__':
    directory = Path(sys.argv[2]).resolve(strict=True)
    check(directory.drive.upper()=='G:')
    report = score(Path(sys.argv[1]),directory)
    result = json.dumps(report,sort_keys=True,separators=(',',':'))+'\n'
    path = HERE/'scores334b.json'
    if '--write' in sys.argv:
        with path.open('x',encoding='utf8',newline='\n') as f:
            f.write(result)
    check(result==path.read_text('utf8'))
    print(digest(path))
