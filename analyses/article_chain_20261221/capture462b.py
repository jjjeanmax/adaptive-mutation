"""Paired replay on issued requests. No raw observations are written."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture461c import archive,c,commit,load,seal_digest,require
from capture447e import validation
from phase_retained462b import ARMS,learn,forecast

OFFSETS = dict(full=None,loss=4,shift0=0,shift1=1,shift2=2,shift3=3)


def paired(train):
    # Reconnect the old extracts to the pinned primary file solely for
    # provenance and chronological checks. Labels never enter this join.
    for src,_,row,rec in c.inputs(train):
        yield src,row,[[x for x in rec['rows'] if x[5]==role] for role in c.ref.ACTORS]
    if not train:
        for src,_,row,lines in validation():
            yield src,row,lines


def inspect(train,blocked,seen=None):
    groups = defaultdict(list)
    pins = {}
    membership = {}
    fingerprints = set()
    audit = Counter()
    for src,row,lines in paired(train):
        fam = src,row['family']
        require(fam not in blocked and row['mode'] in ('mutated','static'))
        groups[fam].append(row['mode'])
        stamp = seal_digest([[(x[7],c.a.operation(x),x[4]) for x in line] for line in lines])
        require(seen is None or stamp not in seen)
        fingerprints.add(stamp)
        events = {x['received_s']:x for x in c.ref.direct(row).values()}
        for actor,line in zip(c.ref.ACTORS,lines,strict=True):
            key = src,row['split'],row['run_id'],actor
            require(key not in pins)
            membership[key] = fam
            pins[key] = seal_digest([(c.a.operation(x),x[4],None) for x in line])
            arrivals = [e for e in row['clients'] if e['actor']==actor]
            times = [e['time_s'] for e in arrivals]
            require(times==sorted(times))
            for i,x in enumerate(line):
                op = c.a.operation(x)
                e = events[x[7]]
                require(c.operation(e)==op and e['status']==x[4])
                audit['start'] += 1
                if i+1<len(line):
                    j = bisect_right(times,x[7])
                    require(j<len(times) and times[j]<line[i+1][7] and arrivals[j]['status']==x[4])
                    audit['prior_code'] += 1
    require(all(sorted(modes)==['mutated','static'] for modes in groups.values()))
    audit['groups'] = len(groups)
    return pins,groups,audit,membership,fingerprints


def capture(smoke):
    for p in [*(c.a.BASE/p for p in c.a.PINS), *(c.ROOT/v[0] for v in c.PINS.values())]:
        require(p.drive.upper() in ('C:','F:') and c.safe(p).is_file())
    train,groups,ta,_,seen = inspect(True,{})
    lines = []
    for key,line in archive(True,True):
        require(train[key]==seal_digest([(o,s,None) for o,s,_ in line]))
        lines.append(line)
    require(len(train)==len(lines)==144 and sum(map(len,lines))==ta['start']==37936)
    model = learn(lines)
    if smoke:
        checks = [line for line in lines if line][:3]
        for line in checks:
            out = {}
            for offset in OFFSETS.values():
                pred = list(forecast(model,line,offset))
                require(len(line)==len(pred))
                require(offset is not None or all(v[0]==v[-1] for v in pred))
                out[str(offset)] = pred
            key = ('r04','train','smoke','lane')
            fam = ('r04','smoke')
            pin = seal_digest((key,fam,[(o,s,None) for o,s,_ in line],out))
            block = key,fam,zlib.compress(json.dumps(out).encode(),1)
            doc = score([block],[pin],training_sample=[(key,line)])
            require(json.loads(json.dumps(doc))==doc)
        print('training only',ta)
        return
    test,_,ca,membership,_ = inspect(False,groups,seen)
    require(not set(train).intersection(test) and ca['groups']==162)
    records,pins = [],[]
    for key,line in archive(False,False):
        require(test.pop(key)==seal_digest(line))
        out = {m:list(forecast(model,line,offset)) for m,offset in OFFSETS.items()}
        pins.append(seal_digest((key,membership[key],line,out)))
        records.append((key,membership[key],zlib.compress(json.dumps(out,separators=(',',':')).encode(),1)))
    require(not test and len(records)==648)
    return records,pins,dict(train=dict(ta),control=dict(ca),models=list(ARMS),offsets=OFFSETS)


def score(records,pins,*,training_sample=None):
    table = defaultdict(Counter)
    changes = defaultdict(Counter)
    families = defaultdict(Counter)
    source = archive(False,True) if training_sample is None else training_sample
    for (saved,fam,raw),pin,(key,line) in zip(records,pins,source,strict=True):
        out = json.loads(zlib.decompress(raw))
        require(saved==key and pin==seal_digest((key,fam,[(o,s,None) for o,s,q in line],out)))
        src,split,_,_ = key
        for mode,rows in out.items():
            cells = [[table[f'{src}/{split}/{mode}/{a}/q{q}'] for q in range(6)] for a in ARMS]
            flips = [[changes[f'{mode}/{a}/q{q}'] for q in range(6)] for a in ARMS]
            group = families[*fam,mode]
            prev = None
            for (_,_,q),vals in zip(line,rows,strict=True):
                bit = 1<<q
                first = q!=prev
                prev = q
                ref = vals[0]
                for i,m in enumerate(vals):
                    hit = int(m==bit)
                    bad = int(not m&bit)
                    v = cells[i][q]
                    v['n'] += 1
                    v['h'] += hit
                    v['e'] += bad
                    if first:
                        v['w'] += 1
                        v['first'] += hit
                        v['excluded'] += bad
                    if m!=ref:
                        f = flips[i][q]
                        f['diff'] += 1
                        f['gain'] += hit
                        f['loss'] += int(ref==bit)
                        f['fixed'] += int(not ref&bit and not bad)
                        f['new'] += int(ref&bit!=0 and bad)
                        if first:
                            f['first_gain'] += hit
                            f['first_loss'] += int(ref==bit)
                        if i==len(vals)-1:
                            group['h'] += hit-int(ref==bit)
                            group['e'] += bad-int(not ref&bit)
                            group['first'] += first*(hit-int(ref==bit))
    require(len(families)==(162 if training_sample is None else 1)*len(OFFSETS))
    by_group = defaultdict(Counter)
    for (src,_,mode),diff in families.items():
        for k in ('h','e','first'):
            by_group[f'{src}/{mode}/{k}'][str((diff[k]>0)-(diff[k]<0))] += 1
    totals = defaultdict(Counter)
    for k,row in table.items():
        src,_,rest = k.split('/',2)
        totals[src+'/'+rest].update(row)
        totals['all/'+rest].update(row)
    for row in totals.values():
        for tag in ('n','h','e','w','first','excluded'):
            row[tag] += 0
    return dict(archive=totals,split=table,changes=changes,groups=by_group)


def audit(doc):
    base = load('results461c.json')['archive']
    for mode in OFFSETS:
        for a in ARMS:
            n = 0
            for q in range(6):
                tag = f'{mode}/{a}/q{q}'
                old = doc['archive'][f'all/{mode}/prep/q{q}']
                v = doc['archive']['all/'+tag]
                require(v['h']+v['e']<=v['n'] and v['first']+v['excluded']<=v['w'])
                require(v['n']==old['n'] and v['w']==old['w'])
                n += v['n']
                for src in ('all','r04','r05','r06'):
                    name = src+'/'+tag
                    if mode in ('full','loss') and a=='prep':
                        require(doc['archive'][name]==base[name])
                if mode=='full' and a=='retain':
                    require(v==old)
                d = Counter(doc['changes']['/'.join((mode,a,f'q{q}'))])
                require(d['gain']-d['loss']==v['h']-old['h'])
                require(d['first_gain']-d['first_loss']==v['first']-old['first'])
                require(d['new']-d['fixed']==v['e']-old['e'])
            require(n==231656)
        for k in ('h','e','first'):
            require(sum(sum(doc['groups'][f'{src}/{mode}/{k}'].values())
                        for src in ('r04','r05','r06'))==162)


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke'],['--audit']))
    mode = sys.argv[1]
    result = HERE/'results462b.json'
    if mode=='--smoke':
        capture(True)
        return
    if mode=='--audit':
        doc = load(result.name)
        require(doc['seal']==load('seal462b.json'))
        audit(doc)
        print('saved counters checked')
        return
    if mode=='--collect':
        require(not result.exists() and not (HERE/'seal462b.json').exists())
    records,pins,meta = capture(False)
    seal = commit(pins,meta,'seal462b.json') if mode=='--collect' else load('seal462b.json')
    require(seal['blocks']==len(records)==648 and seal['observations']==seal_digest(pins)
            and all(seal[k]==v for k,v in meta.items()))
    doc = dict(seal=seal,**score(records,pins))
    audit(doc)
    if mode=='--collect':
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(result.name)==doc)
    print(doc['archive']['all/loss/retain/q2'])


if __name__=='__main__':
    main()
