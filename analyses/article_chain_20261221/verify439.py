"""Aggregate consistency and registered criteria. Not a recording of individual clocks."""
from pathlib import Path
import json

HERE = Path(__file__).resolve().parent


def read(file):
    return json.loads((HERE/file).read_bytes())


def require(test):
    if not test:
        raise ValueError('inconsistent result')


def check():
    doc = read('results439.json')
    s,t,g = doc['seal'],doc['timing'],doc['groups']
    require(s==read('seal439.json') and s['blocks']==276 and s['calls']==t['n']==202466
            and t['switch']==7178 and t['session']==54660 and t['reserve']<=t['in_time'])
    require(s['arms']==['agree','private','previous','placed','gap','all_calls']
            and s['modes']==['full','loss'])
    sums = {'all':[['q'+str(i) for i in range(6)],['r04','r05','r06'],['session','without']],
            'pair_all':[['pair_diff','pair_q0']],
            'pair_diff':[['pair_q'+str(i) for i in range(1,6) if 'pair_q'+str(i) in g],
                         ['pair_sessions_'+str(i) for i in range(3)],
                         ['pair_r04','pair_r05','pair_r06']],
            'change':[[k for k in g if k.startswith('change_q')]]}
    for mode in s['modes']:
        for label,n in dict(first_H=187,pair_q4_both=4338,pair_diff=40411,pair_all=41295,
                            session=t['session'],switch=t['switch'],missing=t['missing']).items():
            require(g[label][mode]['agree']['n']==n)
        for label,bank in g.items():
            ref = bank[mode]['agree']
            require(bank[mode]['placed']==bank[mode]['private'])
            for arm,x in bank[mode].items():
                require(0<=x['reserve']<=x['timely']<=x['exact']<=x['n']==ref['n'])
                require(x['exact']==ref['exact']+x['gain']-x['lost'])
                require(x['excluded']<=x['joint_excluded']<=x['n']-x['exact']
                        and x['wrong']<=x['joint_excluded'])
                if arm!='previous':
                    require(not (x['lost'] or x['new_wrong'] or x['new_joint']))
        for arm in s['arms']:
            for name,partitions in sums.items():
                for items in partitions:
                    for k,v in g[name][mode][arm].items():
                        require(v==sum(g[item][mode][arm][k] for item in items))
        for arm in ['placed','gap','all_calls']:
            good = []
            for i in range(6):
                x = g['q'+str(i)][mode][arm]
                if 5*x['timely']>=4*x['n'] and 20*x['excluded']<=x['n']:
                    good.append(i)
            increase = [g[k][mode][arm]['gain'] for k in ('pair_diff','first_H')]
            extra = g['all'][mode][arm]['new_excluded']
            print(mode,arm,'gains (pairs, H)',increase,'new exclusions',extra,'passed phases',good)


if __name__=='__main__':
    check()
