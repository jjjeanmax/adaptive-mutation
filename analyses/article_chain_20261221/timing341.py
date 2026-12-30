"""Cross-check sealed timing intervals against independent arithmetic completion."""
from collections import Counter,defaultdict
import json
from pathlib import Path
from statistics import median
import sys
import zlib
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture341 as c
from live341 import ARMS,DEST,HERE,check
OUT=HERE/'timing341.json'


def score(pin):
    check(len(pin)==64 and c.digest(DEST)==pin)
    f=json.loads(zlib.decompress(DEST.read_bytes()))
    check(f['binary']==c.setup()[-1] and f['algorithm']==c.pins())
    check(all(c.digest(HERE/path)==h for path,h in f['pins'].items()))
    counts=defaultdict(Counter)
    samples=defaultdict(list)
    blocks=Counter()
    for r in f['results']:
        trial=r['case']+('/after' if r['acked'] else '/held')
        blocks[r['block'],trial,r['first']]+=1
        check(sorted(r['order'])==sorted(ARMS))
        check(r['process_match']==(r['case']!='other'))
        last=r['reader']
        for pos,k in enumerate(r['order']):
            mask,allow,signal,when=r['answers'][k]
            check(last<=when and 0<mask<=63)
            last=when
            check(when<r['returned'] if not r['acked'] else r['returned']<0)
            counts[trial+'/'+k].update(n=1,admitted=allow,linked=signal,all=int(mask==63),
                q0=int(mask==1),other_mask=int(mask not in (1,63)),within=int(when<=250000000),
                before_end=int(when<r['arithmetic']),unique_before_end=int(mask==1 and when<r['arithmetic']))
            for key in (k,k+'/slot'+str(pos)):
                samples[key].append(when)
        samples['arithmetic'].append(r['arithmetic'])
        samples['reader'].append(r['reader'])
    check(len(blocks)==12*6*2 and set(blocks.values())=={2})
    def summary(data):
        return dict(n=len(data),median=median(data),p95=sorted(data)[(95*len(data)-1)//100],maximum=max(data))
    return dict(sha256=pin,counts=counts,ns={k:summary(v) for k,v in samples.items()})


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(c.cap.t.verify_or_write(OUT,score(sys.argv[1]),len(sys.argv)==3))
