"""Reconstruct all decisions and gates without the estimator, scorer or raw archive."""
from collections import Counter
import json
from verify288 import HERE, gates, read, require, sha, unpack


def pinned(name,digest):
    raw = (HERE/name).read_bytes().replace(b'\r\n',b'\n')
    require(sha(raw)==digest)
    return json.loads(raw)


def main():
    before = read('forecasts288')['records']
    polls = read('forecasts288m')['flags']
    old = read('scores288g')
    flags = pinned('forecasts289.json','208307f012146787e2211d502d2b948603009b4c59a22dec00b1a5aaf6f43032')
    new = pinned('scores289.json','d20e29b55d32b1ef125197d1ebf38d0f49bb09a6792b3bd45bba31cb543eac5d')
    require(flags['flags'].keys()==before.keys()==polls.keys() and len(before)==2340)
    require(flags['controls_unaffected']==new['controls_unaffected']==15776)
    require(new['corporate'] is new['delivery'] is None)
    changes, pending, unique, totals = Counter(), Counter(), set(), Counter()
    for key,entry in before.items():
        raw,copy,_ = unpack(entry,3)
        poll, = unpack(polls[key],1)
        open_here, = unpack(flags['flags'][key],1)
        session,mode = key.split('/',1)
        group = 'all_192' if '/' in mode else mode
        for j,(x,y,p,o) in enumerate(zip(raw,copy,poll,open_here,strict=True)):
            require(p in (0,1) and o in (0,1) and 1<=x<=63 and 1<=y<=63)
            veto = (x%2==1 and y%2==0)
            baseline = x|y if veto and p else y
            current = x|y if veto and (p or o) else y
            require(baseline & current==baseline)
            totals[group] += 1
            pending[group] += o
            if baseline!=current:
                require(current==63 and baseline in (2,8))
                changes[group] += 1
                if group=='all_192':
                    unique.add((session,j))
    for view in ('primary','ordered'):
        failures = gates(new['runs'][view])
        require(failures==new['bounds'][view]['by_failed_mask']==gates(old['runs'][view]))
        for group,n in totals.items():
            name = view+'/'+group
            z = new['counts'][name]
            orig = old['counts'][name]
            require(z['scope']['pending']==pending[group])
            require(z['all']['n']==n and z['all']['changed']==changes[group])
            require(z['all']['correct']==orig['all']['correct'])
            require(z['all']['excluded']+changes[group]==orig['all']['excluded'])
            require(z['all']['ambiguous']==orig['all']['ambiguous']+changes[group])
            require(z['gate']['all_four']==orig['gate']['all_four'])
            require(z['pairs']==orig['pairs'] and z['q03']==orig['q03'])
        require(new['distinct'][view]['changed']==len(unique))
    print(dict(changes),len(unique),dict(totals))


if __name__=='__main__':
    main()
