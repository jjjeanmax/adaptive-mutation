"""Separate product requirements from libraries in the prior build environment."""
import io
from collections import defaultdict, Counter
from itertools import product
from snap304 import (Path,sys,require,metadata,collect,json,re,lzma,DAYS,DIST,SECTIONS,
                     HERE,fetch,digest,unpack,write,current,selected)
from repeat304 import samples,available
from score304 import compare,outcome

LEGACY=re.compile(r'libevent(?:-core|-extra|-openssl|-pthreads)?-\d+\.\d+-\d+$')


def packages(blob,wanted,extra=()):
    # Parse complete paragraphs, matching source identities including epochs.
    with lzma.LZMAFile(io.BytesIO(blob)) as stream:
        raw = stream.read(180000001)
    require(len(raw)<=180000000)
    for paragraph in raw.decode('utf8','replace').split('\n\n'):
        if not paragraph:
            continue
        name=paragraph.split('\n',1)[0].removeprefix('Package: ')
        src=re.search(r'^Source: (\S+)(?: \(([^)]+)\))?$',paragraph,re.M)
        producer=src[1] if src else name
        if producer not in wanted:
            continue
        fields={k:v for k,v in re.findall(r'^([A-Za-z0-9-]+): (.*)$',
                                           re.sub(r'\n[ \t]+',' ',paragraph),re.M)}
        require(fields['Package']==name)
        version=(src and src[2]) or fields['Version']
        consumes=set()
        for key in ('Pre-Depends','Depends'):
            for option in re.split(r'[,|]',fields.get(key,'')):
                dep=option.strip().split(' ',1)[0].split(':',1)[0]
                if dep=='libasound2' or LEGACY.fullmatch(dep) or dep in extra:
                    consumes.add(dep)
        yield producer,version,name,sorted(consumes),fields['SHA256'],int(fields['Size'])


def snapshots(cache,rows):
    data=collect(cache)[:10]
    require(all(data))
    index=defaultdict(lambda:defaultdict(dict))
    for day,dist,section in product(DAYS[:5],DIST,SECTIONS):
        names={r['source'] for r in rows if r['day']==day or day==DAYS[4]}
        for src,ver,unit,deps,sha,size in packages(metadata(cache,day,dist,section),names):
            key=dist+'/'+section+'/'+unit
            index[day,src][ver][key]=(deps,sha,size)
    return data,index


def prefix(cache,item,job):
    blob=fetch(cache,job['build_log_url'])
    require(item['log_sha256']==digest(blob))
    lines=unpack(blob,95000000).splitlines()
    ops=[s for s in lines[:item['get_line']] if s.startswith('Get:')][-item['ordinal']:]
    require([s.split()[0] for s in ops]==['Get:'+str(i+1) for i in range(item['ordinal'])])
    require(all(re.match(r'^Get:\d+ \S+ noble(?:-\w+)?/\S+ amd64 \S+ (?:amd64|all) ',s)
                for s in ops))
    require(ops and ' liblzma5 ' in ops[-1])
    return [digest(x.encode()) for x in ops]


def assemble(cache):
    rows=json.loads((HERE/'observations304.json').read_text('utf8'))['rows']
    group=rows[:34]+rows[46:]
    for k,jobs,offset in [('',selected(cache)[:34],0),('c',samples(cache),34)]:
        forecasts=json.loads((HERE/('forecasts304'+k+'.json')).read_text('utf8'))['forecasts']
        for i,row in enumerate(jobs):
            r=group[offset+i]
            p=forecasts[i]
            require(p['notice']==r['notice'])
            run=available(cache,row)[1] if k else next(j for j in current(cache,row)[1] if j['arch_tag']=='amd64')
            r['accepted']=p['accepted']
            r['prefix']=prefix(cache,r,run)
            r['arm']=p['arms']['seen' if k else 'both'][1]
            r['wanted']=p['prior'].get('version')
            r['day']=DAYS[i%3 if k else 3]
            r['alt']='sound' if k else 'event'
    indices,index=snapshots(cache,group)
    important=[]
    for r in group:
        choices=index[r['day'],r['source']]
        snapshot=r['wanted']
        def guess(v):
            if v not in choices:
                return 'unknown'
            deps={d for l,_,_ in choices[v].values() for d in l}
            old=any(LEGACY.fullmatch(d) for d in deps) if r['alt']=='event' else 'libasound2' in deps
            return r['alt'] if old else 'xz'
        direct=guess(snapshot)
        consensus=r['arm'] if direct==r['arm'] else 'unknown'
        unique=guess(next(iter(choices))) if len(choices)==1 else 'unknown'
        r['answers']=dict(history=r['arm'],direct=direct,both=consensus,unique=unique)
        important.append(dict(job=r['job'],date=r['day'],candidate=snapshot,answers=r['answers'],
            prefix=r['prefix'],matches={v:dict(count=len(c),mentions={n:ds for n,(ds,_,_) in c.items() if ds})
                                       for v,c in choices.items()}))
    return group,dict(index=indices,records=important),index


def analyze(group):
    def table(rows):
        out={}
        pairs=[(x,y) for x in rows if x['reason']!='xz' for y in rows if y['reason']=='xz']
        same=[(x,y) for x,y in pairs if x['query']==y['query'] and x['mirror_id']==y['mirror_id']]
        source=[(x,y) for x,y in pairs if x['source']==y['source']]
        prefix=[(x,y) for x,y in same if x['prefix']==y['prefix']]
        def judge(A,B,arm):
            return compare(A['answers'][arm],B['answers'][arm])
        for arm in rows[0]['answers']:
            def tally(ps):
                return Counter(judge(x,y,arm) for x,y in ps)
            out[arm]=dict(labels=Counter(outcome(x['answers'][arm],x['reason']) for x in rows),
                matched=tally(same),full_prefix=tally(prefix),
                simultaneous=tally([(x,y) for x,y in prefix if x['at']==y['at']]),
                ordinal_and_second=tally([(x,y) for x,y in same if x['at']==y['at'] and x['ordinal']==y['ordinal']]),
                same_consumer=tally([(x,y) for x,y in same if x['source']==y['source']]),
                common_line=tally([(x,y) for x,y in source if set(x['prefix']) & set(y['prefix'])]),
                same_first=tally([(x,y) for x,y in source if x['prefix'][0]==y['prefix'][0]]))
        return out
    return dict(april=table(group[:34]),repeated=table(group[34:]),
                late=table([r for r in group[34:] if r['accepted']>'2024-03-30']))


if __name__=='__main__':
    group,extracted,_=assemble(Path(sys.argv[1]))
    report=analyze(group)
    write('controls304.json',dict(**extracted,score=report))
    for k in ('april','late','repeated'):
        print(k,{arm:dict(v['labels']) for arm,v in report[k].items()})
    print(report['april']['history'])
    print(report['late']['history'])
