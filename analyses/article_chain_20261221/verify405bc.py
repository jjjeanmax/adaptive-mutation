"""Verify the aggregate counts and prediction seals for 405B and 405C."""
from pathlib import Path
import json

HERE=Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE/name).read_bytes())


def check(ok,*detail):
    if not ok:
        raise ValueError(detail)


def verify():
    ref=read('results403c.json')['results']
    b=read('results405b.json')['results']
    for task,code in (('405b','4a0a3ac907ba5033ce71d11d205e0587cef60488'),('405c','f6e9fb75b1c0582832baa6716c5706de5bc2a43b')):
        s=read('seal'+task+'.json')
        d=read('results'+task+'.json')
        check(s['program']==code and s['blocks']==s['summary']['records']==276)
        check(s['summary']==d['summary'] and s['observations']==s['summary']['forecasts'])
        check(d['summary']['calls']==202466)
        for mode,groups in d['results'].items():
            check(groups['routine']['base']['n']==133181)
            check(groups['switch']['base']['n']==3005)
            check(groups['opening']['base']['n']==49092)
            check(groups['to_q2']['base']['n']==626)
            check(groups['diff']['base']['n']==40411)
            if task=='405c':
                check('known' not in groups and groups['after_gap']['base']['n']==2124)
                check(groups['witness']['base']==groups['witness_q2']['base'])
                check(groups['witness']['base']['correct']==groups['witness']['base']['n']==11726)
                check(groups['after_gap']['base']['excluded']==(117 if mode=='loss' else 99))
                for arm in ('rank','rank_closed','known','known_closed','known_both'):
                    check(groups['all'][arm]==groups['all']['base'])
            else:
                check(groups['witness_q0']['base']['n']==207)
                check(groups['routine']['closed']['new_ex']==200)
                check(groups['to_q2']['witnessed']['fixed']==(3 if mode=='loss' else 1))
            for tag,arms in groups.items():
                base=arms['base']
                for arm,x in arms.items():
                    check(all(type(v) is int and v>=0 for v in x.values()))
                    check(x['n']==base['n'] and x['correct']+x['excluded']<=x['n'],task,tag,arm)
                    check(x['correct']==base['correct']+x['gain']-x['lost'])
                    check(x['excluded']==base['excluded']+x['new_ex']-x['fixed'])
                    if arm in ('witnessed','any_open','open_world','all_open_world','compact',
                               'rank','rank_both','known','known_both'):
                        check(x['new_ex']==x['gain']==0)
                    if task=='405c' and tag in b[mode] and arm in ('base','compact','compact_closed'):
                        if tag.startswith('witness') or tag=='routine_twin':
                            continue
                        before=dict(base='base',compact='witnessed',compact_closed='closed')[arm]
                        check(x==b[mode][tag][before],tag,arm)
                    if task=='405b' and mode=='loss' and arm=='prev' and tag in ref:
                        check(all(x[k]==ref[tag]['prev'][k] for k in ('n','excluded','correct')))
            for total,parts in (
                ('all',['routine','other']), ('all',['r04','r05','r06']),
                ('all',['q'+str(q) for q in range(6)]),
                ('opening',['routine_opening','other_opening']),
                ('opening',['r04_opening','r05_opening','r06_opening']),
                ('opening',['opening_q0','opening_q2']),
                ('switch',['to_q'+str(q) for q in range(6)]),
                ('diff',['pair_q'+str(q) for q in range(1,6)])):
                for arm,x in groups[total].items():
                    for field,value in x.items():
                        check(value==sum(groups[p][arm][field] for p in parts),task,mode,total,field,arm)
            print(task, mode, 'per-phase, archive, calls and paired totals consistent')


if __name__=='__main__':
    verify()
