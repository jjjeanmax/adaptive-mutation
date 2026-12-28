"""Rebuild all candidate masks from sealed arrays without importing estimator code."""
from collections import Counter
from verify289 import pinned
from verify288 import gates, read, require, unpack


def main():
    before = read('forecasts288')['records']
    polls = read('forecasts288m')['flags']
    ties = pinned('forecasts289.json','208307f012146787e2211d502d2b948603009b4c59a22dec00b1a5aaf6f43032')['flags']
    f = pinned('forecasts290.json','61ab640a640706688f86b1c8e8fed202f0c159001ecb2f1e24b948f94e8b8e79')
    g = pinned('forecasts290d.json','4d90f004ab5a39d4d2ef9f9edd249c6e0863885f5f65da855f31da5a49a5a9f1')
    s = pinned('scores290.json','a45981a39f825c7d981ee641b7f9f228a514656c77580b9f53b96a3b3bc089f9')
    d = pinned('scores290d.json','8a30ed5f5dc6ffb706d22ce207aec15c22b61fa0aa354557a222119da05a5854')
    h = pinned('scores290h.json','ef8eff5ad02c6af8c3b2e010a1d9737d0cd657b2eaf8d3b458469ccb94ea6780')
    require(before.keys()==polls.keys()==ties.keys()==f['flags'].keys()==g['flags'].keys())
    require(len(before)==2340 and len(f['controls'])==480 and f['controls'].keys()==g['controls'].keys())
    counted, changed, distinct = Counter(), Counter(), set()
    for key,entry in before.items():
        raw,copy,_ = unpack(entry,3)
        poll, = unpack(polls[key],1)
        opened, = unpack(ties[key],1)
        evidence, = unpack(f['flags'][key],1)
        possible, = unpack(g['flags'][key],1)
        session,mode = key.split('/',1)
        group = 'all_192' if '/' in mode else mode
        for j,(x,y,p,o,e,ok) in enumerate(zip(raw,copy,poll,opened,evidence,possible,strict=True)):
            require(p in (0,1) and o in (0,1) and e in (0,2,8) and ok in (0,1))
            old = (x|y) if (p or o) and x%2 and not y%2 else y
            use = old==63 and (e==8 or e==y==2)
            now = e if use else old
            require((old if ok else now)==now and (now|ok)==now)
            counted[group] += 1
            if use:
                changed[group,e] += 1
                if group=='all_192':
                    distinct.add((session,j))
    require(len(distinct)==87 and counted['all_192']==6088*192)
    for group,n in counted.items():
        for arm,bits in [('joint',(2,8)),('denial',(2,)),('registered',(8,))]:
            cell = s['counts']['primary/'+arm+'/'+group]['all']
            require(cell['n']==n and cell['changed']==sum(changed[group,e] for e in bits))
    for bundle in (s,d):
        require(bundle['delivery'] is bundle['corporate'] is None)
        for name,rows in bundle['runs'].items():
            failures = gates(rows)
            require(failures==bundle['bounds'][name]['by_failed_mask'])
            require(failures['0']==bundle['counts'][name+'/all_192']['gate']['all_four'])
    for name,rows in d['runs'].items():
        require(rows==s['runs'][name.split('/')[0]+'/joint'])
    ref = Counter()
    for name,pairs in f['controls'].items():
        case,_,_,_,shape = name.split('/')
        for (x,y),ok in zip(pairs,g['controls'][name],strict=True):
            require(ok is True and (x==y or x==63 and y in (2,8)))
            for arm,value in (('veto',x),('union',y|1)):
                label = case+'/'+shape+'/'+arm
                for field,v in [('n',1),('correct',value==1),('ambiguous',value.bit_count()>1),
                                ('excluded',not value&1),('restored_vs_290',bool(value&1) and not y&1)]:
                    ref[label,field] += v
    for (name,field),count in ref.items():
        require(d['ordinary'][name][field]==count)
    require(h['lines']==160 and h['corporate'] is h['delivery'] is None)
    held = Counter()
    for name,row in h['cells'].items():
        case,change,arm,mode = name.split('/')
        require(row['n']==row['correct']+row['uncertain_with_truth']+row['excluded'])
        require(row['ambiguous']==row['uncertain_with_truth']+row['uncertain_without_truth'])
        if mode!='all' or change=='original':
            continue
        for stat,value in row.items():
            require(value==sum(h['cells'][name[:-3]+loss][stat] for loss in
                               ('first','intact','silent','burst')))
        if arm=='union':
            held.update(row)
    require((held['n'],held['correct'],held['excluded'],held['new_exclusions'])==(3120,442,1354,116))
    print('OK',dict(counted),dict(changed),len(distinct),held['new_exclusions'])


if __name__ == '__main__':
    main()
