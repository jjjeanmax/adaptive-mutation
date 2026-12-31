"""Audit published aggregates, partitions and frozen identifiers. No raw inputs."""
from collections import Counter, defaultdict
from pathlib import Path
import json

HERE = Path(__file__).resolve().parent


def read(key):
    return json.loads((HERE/(key+'.json')).read_bytes())


def require(ok, label):
    if not ok:
        raise ValueError(label)


def partition(total, parts, label):
    summary = Counter()
    for part in parts:
        summary.update(part)
    require(dict(summary)==total, label)


def intake(suffix, n, arms, expected, m):
    doc = read('results399'+suffix)
    seal = read('seal399'+suffix)
    require(doc['seal']==seal and seal['triples']==n and doc['identities']==3*n, 'seal')
    for key in ('effects','forecasts','observations','inputs'):
        require(len(bytes.fromhex(seal[key]))==32,key)
    g = doc['groups']
    for arm, full in zip(arms,expected,strict=True):
        total = g[arm+'/all']
        require(total['n']==n and total['own']==n and total['full']==full,arm)
        require(total['exclusive_hit']==n and total['relation_hit']==n,arm)
        require(total['guard_open']==n,arm)
        if arm=='indexed':
            require(total['forced_hit']==total['forced_wrong']==n//2,arm)
        else:
            require(total['forced_open']==n,arm)
        require(total['exclusive_timely']==full<=total['eligible']<=n,arm)
        phases = ['q'+str(i) for i in range(6)]
        splits = [phases, ['same','other_account','replacement','return']]
        if suffix:
            splits += [['1','4','16','64'],['first','later'],['new','after','repeat']]
            for size in (1,4,16,64):
                sub = arm+'/'+str(size)
                require(g[sub]['n']==120*size,sub)
                partition(g[sub],(g[sub+'/'+q] for q in phases),sub)
        for split in splits:
            partition(total,(g[arm+'/'+tag] for tag in split),arm+str(split))
    c=g['changes']
    require(c['n']==n and c['gained']-c['lost']==expected[1]-expected[0], 'changes')
    for name in ('single_change','other_job','missing_root','no_roles'):
        require(g['check/'+name]['exclusive_open']==m,name)
    for name,metric in [('single_scope','relation_unknown'),('shared_scope','relation_wrong'),
                        ('shared_change','exclusive_wrong')]:
        require(g['check/'+name][metric]==m,name)
    if suffix:
        require(g['reuse/first']['full']==g['reuse/1']['full']==0,'cold')
        require(g['reuse/after']['full']==2738 and g['reuse/repeat']['full']==2789,'mix')
        require(g['reuse/all']['eligible']==7994 and c['lost']==0,'ready')
    print('intake',n,expected,c)


def public():
    data=read('results399e')
    target=data['summary']['target']
    others=data['summary']['others']
    require(data['window']['elapsed_s']==126 and target['no_reviews']==1,'target')
    require(others['prior_approval']==others['n']==17 and others['faster_or_equal']==11,'reviews')
    runs=data['runs']
    require(len({x['id'] for x in runs})==3 and sum(x['by_source'] for x in runs)==2,'runs')
    require(sum(x['by_merge'] for x in runs)==1 and not any(x['by_number'] for x in runs),'link')
    print('metadata',others['n']+1,len(runs))


def transitions():
    doc=read('results399c')
    require(doc['seal']==read('seal399c') and len(doc['blocks'])==doc['seal']['blocks']==8,'seal C')
    merged=defaultdict(lambda:defaultdict(Counter))
    plan=set()
    for block in doc['blocks']:
        b,d,l=block['pace'],block['dwell'],block['level']
        plan.add((b,d,l))
        for key,row in block['counts'].items():
            for tag in ('all','pace'+str(b),'dwell'+str(d),f'cell{b}{d}'):
                merged[tag][key].update(row)
    require(plan=={(b,d,l) for b in (0,1) for d in (0,1) for l in (3,5)},'design')
    require(json.loads(json.dumps(merged))==doc['totals'],'block aggregation')
    g=doc['totals']['all']
    require(g['delivery']==dict(n=33,late=0,routine=0),'receipt')
    require(g['issued/count/q4']['excluded']==1,'missed transition-only error')
    for arm,values in [('old',[0,8,8,15,1,2]),('bounded',[0,8,8,15,2,3]),
                       ('old_loss',[0,8,5,12,1,2]),('bounded_loss',[0,8,5,12,2,3])]:
        require([g[arm+'/q'+str(q)]['strict'] for q in range(6)]==values,arm)
        require(not any(v['excluded'] for k,v in g.items()
                        if k.startswith('issued/'+arm+'/')),arm)
    require(g['bounded/all']['exact']==86 and g['bounded/all']['possible_strict']==37,'limit')
    for key in ('bounded','bounded_loss'):
        require(merged['pace0']['change/'+key]['gained']==0 and
                merged['pace1']['change/'+key]['gained']==2,'pace')
    for suffix in ('','_loss'):
        base=g['old'+suffix+'/all']
        for variant in ('old','count','bounded','preserve'):
            name=variant+suffix
            total=g[name+'/all']
            require(total['n']==base['n'],name)
            partition(total,(g[name+'/q'+str(q)] for q in range(6)),name)
            for q in range(6):
                v=g[name+'/q'+str(q)]
                require(v['strict']<=v['own']<=v['exact']<=v['n']-v['excluded'],name)
                require(v['strict']<=v['possible_strict']<=v['common']<=v['n'],name)
            if variant!='old':
                c=g['change/'+name]
                require(total['strict']-base['strict']==c['gained']-c['lost'],name)
                require(total['excluded']-base['excluded']==c['added_exclusion']-c['removed_exclusion'],name)
            print(name,total['n'],total['strict'],total['excluded'])


if __name__=='__main__':
    intake('',1440,('indexed','inline'),(6,0),1440)
    intake('b',10200,('inline','reuse'),(20,5527),480)
    public()
    transitions()
