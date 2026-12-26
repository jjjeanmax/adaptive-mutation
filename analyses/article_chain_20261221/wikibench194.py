"""Independent offline audit of Wikibench v1 (CC0), Kuo et al., CHI 2024.
https://arxiv.org/abs/2402.14147
Source and license: https://github.com/tskuo/Wikibench/tree/main/dataset
Metadata: https://www.mediawiki.org/wiki/API:Revisions
python -B wikibench194.py --fetch CACHE_PATH  # new private file, compare to prior snapshot
python -B wikibench194.py CACHE_PATH          # offline replay versus stored totals
No names, notes, raw titles, source text, raw URLs, or actor identifiers in outputs.
Relative timestamps are seconds, sizes bytes. IDs replaced by local ordinal keys.
"""
import collections, datetime, email.utils, hashlib, json, pathlib, sys, time
from urllib.request import Request, urlopen
from urllib.parse import urlencode
from urllib.error import HTTPError

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE / 'wikibench194.json'
SOURCE = 'https://raw.githubusercontent.com/tskuo/Wikibench/185e7e3a5fa7c81e9ba282fb69fe7637e3154a2e/dataset/Wikibench_Dataset.json'
SHA = 'fa48ca66d02c518201ccb22cc64d92b5f934b7d3d2f9e03e99f35d81fd37a52d'
UA = 'AdaptiveMutationResearch/0.1 (https://github.com/jjjeanmax/adaptive-mutation)'
EPOCH = 0
def digest(b):
    return hashlib.sha256(b).hexdigest()
def get(url):
    try:
        with urlopen(Request(url, headers={'User-Agent':UA}), timeout=20) as f:
            return f.read()
    except HTTPError as exc:
        raise SystemExit('HTTP '+str(exc.code)+'; stopped without retry')
def seconds(s):
    return int(email.utils.parsedate_to_datetime(s).timestamp())
def encode_label(facet, positive):
    def bit(s):
        if s not in (['good faith','bad faith'] if positive=='good faith' else ['damaging','not damaging']):
            raise ValueError('Unrecognized label')
        return int(s == positive)
    votes = sorted([seconds(v['created'])-EPOCH,seconds(v['touched'])-EPOCH,bit(v['label']),int(v['lowConfidence'])] for v in facet['individualLabels'])
    if any(v[0]>v[1] for v in votes): raise ValueError('Bad timestamps')
    return {'primary':bit(facet['primaryLabel']['label']), 'votes':votes}
def strict(facet):
    return len(facet['votes'])>=2 and all(v[2]==facet['primary'] and v[3]==0 for v in facet['votes'])
def eligible(row):
    return row['unique_new'] and row['old'] is not None and row['damage']['primary']==1 and strict(row['damage']) and strict(row['intent'])
def capture():
    global EPOCH
    data = get(SOURCE)
    if digest(data)!=SHA: raise SystemExit('Source digest mismatch')
    entities=list(json.loads(data).values())
    EPOCH=min(seconds(v['created']) for x in entities for k in ('editDamage','userIntent') for v in x['facets'][k]['individualLabels'])
    ids=[x['entityId'].split('/') for x in entities]
    counts=collections.Counter(b for a,b in ids)
    # Keep only integer aliases, stable in this snapshot.
    alias={n:i+1 for i,n in enumerate(sorted(set(int(s) for p in ids for s in p if s!='false')))}
    rows=[]
    wanted=set()
    for x,(a,b) in zip(entities,ids):
        row={'unique_new':counts[b]==1,'old':None if a=='false' else alias[int(a)],'new':alias[int(b)],
             'damage':encode_label(x['facets']['editDamage'],'damaging'), 'intent':encode_label(x['facets']['userIntent'],'good faith')}
        rows.append(row)
        if eligible(row): wanted.update((int(a),int(b)))
    wanted=sorted(wanted)
    if len(wanted)!=309: raise SystemExit('Unexpected metadata request size')
    metadata={}
    pages={}
    for i in range(0,len(wanted),50):
        if i: time.sleep(1.25)
        params=urlencode(dict(action='query',format='json',formatversion=2,prop='revisions',rvprop='ids|timestamp|size',revids='|'.join(map(str,wanted[i:i+50]))))
        doc=json.loads(get('https://en.wikipedia.org/w/api.php?'+params))
        if 'error' in doc or 'continue' in doc or 'query' not in doc: raise SystemExit('Incomplete API response')
        for p in doc['query'].get('pages',[]):
            for r in p.get('revisions',[]):
                if 'size' not in r or 'timestamp' not in r: continue
                rid=alias[r['revid']]
                if rid in metadata: raise ValueError('Repeated revision')
                pid=pages.setdefault(p['pageid'],len(pages)+1)
                metadata[rid]={'revid':rid,'parentid':alias.get(r['parentid']), 'pageid':pid,'ns':p['ns'],
                    'timestamp':int(datetime.datetime.fromisoformat(r['timestamp'].replace('Z','+00:00')).timestamp())-EPOCH,'size':r['size']}
    return {'source_sha256':SHA,'requested':len(wanted),'rows':rows,'metadata':list(metadata.values())}

def ratio(a,b):
    return [a,b]
def vote_trial(rows):
    # This measure reads ONLY individual intent votes and neither primary intent nor edit metadata.
    reasons=collections.Counter()
    cells=collections.Counter()
    for x in rows:
        vs=sorted(x['intent']['votes'])
        if len(vs)<2: reasons['only_one']+=1; continue
        a, later=vs[0],vs[1:]
        if a[1]>=min(v[0] for v in later):
            reasons['order_not_strict']+=1; continue
        if a[3]: reasons['low_confidence_first']+=1; continue
        refs={v[2] for v in later}
        if len(refs)!=1: reasons['later_disagreement']+=1; continue
        cells[a[2],next(iter(refs))]+=1
    n=sum(cells.values())
    if n+sum(reasons.values())!=len(rows): raise ValueError('Count mismatch')
    return {'input':len(rows),'excluded':dict(reasons),'first_by_later_bad_good':[[cells[i,j] for j in (0,1)] for i in (0,1)],
            'agree':ratio(cells[0,0]+cells[1,1],n),
            'agree_first_good':ratio(cells[1,1],cells[1,0]+cells[1,1]),'agree_first_bad':ratio(cells[0,0],cells[0,0]+cells[0,1]),
            'agree_later_good':ratio(cells[1,1],cells[0,1]+cells[1,1]),'agree_later_bad':ratio(cells[0,0],cells[1,0]+cells[0,0])}
def group(records,key):
    bins=collections.defaultdict(collections.Counter)
    for x in records: bins[tuple(x[k] for k in key)][x['good']]+=1
    mixed=[v for v in bins.values() if len(v)==2]
    return {'groups':len(bins),'mixed':len(mixed),'mixed_rows':sum(sum(v.values()) for v in mixed),
            'pairs_without_reuse':sum(min(v.values()) for v in mixed),'pure_rows':len(records)-sum(sum(v.values()) for v in mixed),
            'empirical_max_correct':ratio(sum(max(v.values()) for v in bins.values()),len(records))}
def calculate(db):
    if db['source_sha256']!=SHA: raise SystemExit('Wrong source')
    rows=db['rows']
    damaging=[x for x in rows if x['damage']['primary']]
    chosen=[x for x in rows if eligible(x)]
    md={x['revid']:x for x in db['metadata']}
    skipped=collections.Counter()
    validated=[]
    for row in chosen:
        a,b=(md.get(row[k]) for k in ('old','new'))
        if not a or not b: skipped['missing']+=1; continue
        if a['pageid']!=b['pageid']: skipped['wrong_page']+=1; continue
        if b['parentid']!=a['revid']: skipped['multi_revision']+=1; continue
        if b['timestamp']>=min(v[0] for k in ('damage','intent') for v in row[k]['votes']): skipped['late']+=1; continue
        delta=b['size']-a['size']
        validated.append(dict(page=b['pageid'],ns=b['ns'],old=a['size'],delta=delta,direction=(delta>0)-(delta<0),good=row['intent']['primary']))
    return {'source_sha256':SHA,'total_diffs':len(rows),'unique_new':len(set(x['new'] for x in rows)),
            'damage_votes':sum(len(x['damage']['votes']) for x in rows),'intent_votes':sum(len(x['intent']['votes']) for x in rows),
            'all_damaging_vote_agreement':vote_trial(damaging),
            'two_later':vote_trial([x for x in damaging if len(x['intent']['votes'])>=3]),
            'sensitivity_unique_targets':vote_trial([x for x in damaging if x['unique_new']]),
            'sensitivity_strict_damage':vote_trial([x for x in damaging if strict(x['damage'])]),
            'strict_diffs_before_metadata':len(chosen),'requested_revisions':db['requested'],'retrieved_revisions':len(md),
            'skipped':dict(skipped),'validated':len(validated),'good':sum(x['good'] for x in validated),
            'bad':sum(1-x['good'] for x in validated),
            'comparisons':{'_'.join(key):group(validated,key) for key in [
                ('page',),('page','direction'),('page','direction','delta'),('ns','direction'),('ns','direction','delta'),('ns','old','delta')]}}
def pack(v):
    return (json.dumps(v,ensure_ascii=True,indent=2,sort_keys=True)+'\n').encode()
if __name__=='__main__':
    args = sys.argv[1:]
    if len(args)==2 and args[0]=='--fetch':
        path = pathlib.Path(args[1])
        if path.exists():
            raise SystemExit('Choose an unused path for the local cache')
        raw = pack(capture())
        with path.open('xb') as f:
            f.write(raw)
    elif len(args)==1:
        raw = pathlib.Path(args[0]).read_bytes()
    else:
        raise SystemExit('Usage: wikibench194.py [--fetch] CACHE_PATH')
    result = calculate(json.loads(raw))
    result['cache_sha256'] = digest(raw)
    expected = json.loads(OUT.read_bytes())
    pin = expected.pop('cache_sha256')
    current = result.pop('cache_sha256')
    print('Snapshot identical:', pin == current)
    if result != expected:
        raise SystemExit('Totals changed. Inspect the new snapshot separately.')
    print('Aggregates match')
