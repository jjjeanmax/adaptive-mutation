"""Only after a distinct seal. All labels enter here."""
from collections import Counter,defaultdict
from pathlib import Path
import json
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import freq_capture342 as test
from freq_capture342 import c,check,H,HERE,DEST


def count(row,mask,q):
    check(0<mask<64 and type(q) is int and 0<=q<6)
    row.update(n=1,exact=int(mask==1<<q),excluded=int(not mask&(1<<q)),
               uncertain=int(mask.bit_count()>1))


def score(pin):
    check(len(pin)==64 and H(DEST.read_bytes())==pin)
    data=json.loads(zlib.decompress(DEST.read_bytes()))
    check(data['pins']==test.pins())
    totals=defaultdict(Counter)
    tests=defaultdict(Counter)
    pairs=defaultdict(Counter)
    restart=defaultdict(Counter)
    def finish(label,phase):
        ok=True
        for q,t in phase.items():
            totals[label+'/'+str(q)].update(t)
            good=t['exact']*5>=4*t['n'] and t['excluded']*20<=t['n']
            if not good:
                tests[label]['failed_q'+str(q)]+=1
            ok=ok and good
        tests[label].update(records=1,present=int(ok),full=int(len(phase)==6),
                            passed=int(ok and len(phase)==6))
    for (family,name,obs),(source,cell,group) in zip(data['rows'],c.batches(),strict=True):
        check((family,name)==(source,cell))
        root=family+'/'+name
        phase=defaultdict(Counter)
        match=[]
        for i,(text,(case,_)) in enumerate(zip(obs,group,strict=True)):
            values=bytes.fromhex(text)
            if family=='pair':
                check(len(values)==1)
                match.append((case[-1][2],values[0]))
                continue
            for j,(mask,(_,_,q)) in enumerate(zip(values,case,strict=True)):
                count(phase[q],mask,q)
                if j==0:
                    count(totals['first/'+root+'/'+str(q)],mask,q)
                if family=='old' and q==0:
                    count(totals[root+'/line'+str(i)],mask,q)
        if family=='pair':
            (q,a),(p,b)=sorted(match)
            check((q,p)==(0,3))
            pairs[root].update(n=1,same=int(a==b),both=int(a==1 and b==8),
                    excluded_normal=int(not a&1),excluded_training=int(not b&8))
        else:
            finish(root,phase)
            if '/nine/' in root:
                finish(family+'/nine',phase)
    from score294 import metadata
    for text,(_,edges,_,views) in zip(data['r08'],metadata(test.r.ROOT),strict=True):
        values=bytes.fromhex(text)
        for k,mode in enumerate(('registered','strict')):
            for label in ('ordered','primary'):
                root='r08/'+mode+'/'+label
                phase=defaultdict(Counter)
                for v,q in zip(values[k::2],views[label],strict=True):
                    count(phase[q],v,q)
                finish(root,phase)
            for q,x,y,_ in edges:
                if q==3:
                    pairs['r08/'+mode].update(n=1,both=int(values[2*x+k]==1 and values[2*y+k]==8))
    for triple,(requests,cut,changed) in zip(data['again'],test.switches(),strict=True):
        gap=next((i for i,t in enumerate(requests) if t['after_gap']),None)
        if gap is None:
            continue
        check(cut==gap and cut>0)
        a,b=requests[cut-1]['stage'],requests[cut]['stage']
        root=f'{a}-{b}/'+('new' if changed else 'same')
        for action,text in zip(('keep','start','reset'),triple,strict=True):
            for i,(mask,row) in enumerate(zip(bytes.fromhex(text),requests[cut:],strict=True)):
                q=row['stage']
                check(q==b)
                period='early' if i<5 else 'late'
                for key in (root,'all','q'+str(b)):
                    count(restart[key+'/'+action+'/'+period],mask,q)
                    if i==0:
                        count(restart[key+'/'+action+'/first'],mask,q)
    check(restart['all/keep/first']['n']==576 and H(DEST.read_bytes())==pin)
    return dict(sha256=pin,totals=totals,tests=tests,pairs=pairs,restart=restart)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(c.d.old.cap.t.verify_or_write(HERE/'freq342.json',score(sys.argv[1]),len(sys.argv)==3))
