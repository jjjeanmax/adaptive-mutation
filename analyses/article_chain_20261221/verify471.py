"""Verify the frozen 471 aggregate tables without replay or archive access.

Visible changes refer to successive assigned requests. Actual changes use
the scenario clock alone, including transitions with no request. The public
tables establish counts, not mask equality per request or live delivery time.
"""
from collections import Counter
from copy import deepcopy
from itertools import product
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from verify462 import source, numbers, require
from verify470 import reference, digest

REV = 'dd4d7f2cbcdaa6bf0e2442b46faa1aad5565ccc0'
SOURCES = ('r04','r05','r06')
RULES = ['base','switch','pooled','operation','union','code']
CHANNELS = ['none','fifth','full']
Q = '012345'


def total(rows):
    return sum(map(Counter,rows),Counter())


def edges(e, old):
    parts = old['counts']
    require(set(e) == {'all',*SOURCES,*parts},'edge partitions')
    for level in (*SOURCES,'all'):
        pieces = SOURCES if level == 'all' else [k for k in parts if k.startswith(level+'/')]
        require(set(e[level]) == set().union(*(e[p] for p in pieces)),level)
        for key,row in e[level].items():
            require(Counter(row) == total(e[p].get(key,{}) for p in pieces),(level,key))
    for p,tab in e.items():
        require(all(type(n) is int and n >= 0 for x in tab.values() for n in x.values()),p)
        t = Counter(tab['totals'])
        paths = Counter(tab.get('hidden_paths',{}))
        require(set(paths) <= {f'{a}>0>1' for a in Q[1:]},p)
        hidden = sum(paths.values())
        require(t['actual'] == t['spanned']+t['before_first']+t['after_last']+t['no_line_changes'],p)
        require(t['spanned'] == t['direct']+2*hidden and t['visible'] == t['direct']+t['skipped'],p)
        require(hidden == t['skipped']+t['same_label_excursions'] and
                paths['1>0>1'] == t['same_label_excursions'],p)
        require(t['routine']+t['scenario'] == t['assigned'],p)
        require(t['active_at_cut'] == t['post_cut_end'] and
                t['right_censored'] == t['ends_after_cut'],p)
        if p in parts:
            require(numbers(t,'sessions assigned') == numbers(parts[p],'sessions assigned'),p)
        for q in Q:
            x = Counter(tab['target/'+q])
            actual = total(v for k,v in tab.items() if k.startswith('actual/') and k.endswith('>'+q))
            visible = total(v for k,v in tab.items() if k.startswith('visible/') and k.endswith('>'+q))
            require(actual == x and visible['n'] == x['direct']+x['skipped'],(p,q))
            if p in parts:
                ref = old['by'][p+'/none/'+q]
                require(ref.get('t',0) == visible['n'],(p,q,'470'))
                if q == '0':
                    require(ref['n'] == t['routine']+t['scenario_q0'],(p,'separate q0'))
                require(old['into1'].get(f'{p}/none/{q}',{}).get('n',0) ==
                        tab.get(f'visible/{q}>1',{}).get('n',0),(p,q,'visible origin'))
        for k,r in tab.items():
            x = Counter(r)
            if k.startswith('actual/'):
                require(x['n'] == x['seen']+x['unseen'] == x['receipt250']+x['no_receipt250'],k)
                require(x['seen'] == x['first250']+x['later'] == x['direct']+x['skipped']+
                        x['first_record']+x['same_label_excursions'],k)
                require(x['short_end'] <= x['final_interval'] <= x['n']-x['short_next'],k)
                require(x['unseen_short_end'] <= min(x['unseen'],x['short_end']) and
                        x['unseen_short_next'] <= min(x['unseen'],x['short_next']),k)
            if k.startswith('visible/'):
                a,b = k.split('/')[1].split('>')
                require(x['n'] == x['direct']+x['skipped'] and
                        x['direct'] == tab[f'actual/{a}>{b}']['direct'],k)
                require(x['skipped'] == (paths[f'{a}>0>1'] if b == '1' else 0),k)
                if b == '1' and a in '24':
                    for mode,code in [('direct','409'),('skipped','200')]:
                        require(x[mode] == x[mode+'_previous_'+code] ==
                                x[mode+'_receipt_'+code] == x[mode+'_first250'],(p,k,mode))
        z = Counter(tab['target/0'])
        all_q = total(tab['target/'+q] for q in Q)
        require(all_q['n'] == t['actual'] and all_q['unseen'] == t['after_last']+hidden,p)
        require(all_q['final_interval'] == t['sessions']-t['no_scenario_requests'] ==
                z['final_interval']+t['active_at_cut'],p)
        require(z['n'] == t['stopped'] == z['final_interval']+z['next_episode'],p)
        require(z['seen'] == z['registry'] == t['registry_zero'] == t['then_one'] and
                z['first250'] == z['receipt250'] == 0,p)
    tab = e['all']
    require(numbers(tab['totals'],'sessions assigned routine scenario scenario_q0') ==
            (324,231656,150980,80676,1084),'workload')
    require(sum(v['unassigned'] for v in parts.values()) == 2650,'unassigned')
    require(numbers(tab['totals'],'actual visible direct skipped same_label_excursions before_first after_last') ==
            (3599,3464,3448,16,10,33,66),'edge counts')
    require(numbers(tab['target/0'],'n seen first250 unseen_short_end') == (931,847,0,10),'stops')
    require(numbers(tab['target/1'],'n direct skipped same_label_excursions first_record') ==
            (1210,1151,16,10,33),'q1 timeline')
    require(numbers(tab['visible/2>1'],'n direct skipped') == (41,36,5) and
            numbers(tab['visible/4>1'],'n direct skipped') == (16,13,3) and
            numbers(e['r06']['visible/4>1'],'n direct skipped') == (12,9,3),'origins')


def first(x,observed,tag):
    require(numbers(x,'n seen first250') == numbers(observed,'n seen first250'),tag)
    n,s,f,h,e,b = numbers(x,'n seen first250 h e h250')
    require(h+e <= s <= n and b <= min(h,f) and h-b <= s-f,tag)


def validate(d,e,old):
    edges(e,old)
    meta = d['seal']
    require(meta['rules'] == RULES and meta['channels'] == CHANNELS and meta['blocks'] == 324
            and meta['restart'] == ['C','D'] and meta['states'] == 1943,'plan')
    prefixes = ['/'.join(parts)+'/' for parts in product(SOURCES,CHANNELS,RULES)]
    for section in ('by','entry','origin'):
        keys = {p+q for p,q in product(prefixes,Q) if section != 'origin'
                or f'actual/{q}>1' in e[p[:3]]}
        require(set(d[section]) == keys,section)
        require(all(type(n) is int and n >= 0 for x in d[section].values() for n in x.values()),section)
    for src,ch,rule in product(SOURCES,CHANNELS,RULES):
        prefix = f'{src}/{ch}/{rule}/'
        parts = [p for p in old['counts'] if p.startswith(src+'/')]
        origins = Counter()
        for q in Q:
            k = prefix+q
            base = f'{src}/{ch}/base/{q}'
            x = Counter(d['by'][k])
            y = Counter(d['entry'][k])
            v = total(old['by'][f'{p}/{ch}/{q}'] for p in parts)
            require(numbers(v,'n h e t th te') == numbers(d['by'][base],'n h e t th te'), (k,'470'))
            require(x['n'] == v['n'] and x['t'] == v['t'],k)
            require(x['e']-v['e'] == x['added']-x['removed'] and
                    x['diff'] == x['removed'] and not x['added'],k)
            require(not x['diff'] or q == '1',k)
            require(x['h']+x['e']+(x['diff'] if rule == 'union' else 0) == x['n'],k)
            require(x['t']-x['th']-x['te'] == x['n']-x['h']-x['e'] and
                    x['te'] == v['te']-x['removed'] and x['th'] <= x['h'] and x['te'] <= x['e'],k)
            first(y,e[src]['target/'+q],k)
            # The extra first requests at a real change were all correct here.
            require(y['seen'] >= x['t'] and y['h']-x['th'] == y['seen']-x['t'] and y['e'] == x['te'],k)
            if k in d['origin']:
                z = Counter(d['origin'][k])
                first(z,e[src][f'actual/{q}>1'],k)
                origins.update(z)
                if q not in '04':
                    require(z == Counter(d['origin'][base]),k)
            for section in ('by','entry','origin'):
                table = d[section]
                if k not in table:
                    continue
                if rule == 'operation':
                    # Matched aggregate fields do not establish matched individual decisions.
                    require(table[k] == table[f'{src}/{ch}/pooled/{q}'],(k,'tallies'))
                if rule == 'code':
                    require(table[k] == table[base],(k,'code'))
                if rule == 'union':
                    pool = table[f'{src}/{ch}/pooled/{q}']
                    require(numbers(table[k],'h th h250') == numbers(table[base],'h th h250')
                            and numbers(table[k],'e te') == numbers(pool,'e te'),(k,'union'))
        require(origins == Counter(d['entry'][prefix+'1']),prefix)

    def summary(section,ch,rule,q=None):
        return total(x for k,x in d[section].items() if f'/{ch}/{rule}/' in k and
                     (q is None or k.endswith('/'+q)))

    for ch,values in zip(CHANNELS,[(1261,79,67,2592,13,9,10),
                                  (956,61,49,2610,5,5,6),
                                  (878,53,41,2618,0,0,1)],strict=True):
        err,te,q1,h250,from4,sw,gain = values
        for rule in RULES:
            removed = sw if rule == 'switch' else gain if rule in ('pooled','union','operation') else 0
            hits = 0 if rule == 'union' else removed
            a = summary('by',ch,rule)
            b = summary('entry',ch,rule)
            u = summary('origin',ch,rule)
            four = summary('origin',ch,rule,'4')
            require(numbers(a,'n t e te removed') == (231656,3464,err-removed,te-removed,removed),rule)
            require(numbers(b,'n seen first250 h250 e') == (3599,3507,2660,h250+hits,te-removed),rule)
            require(numbers(u,'n h e') == (1210,1210-q1+hits,q1-removed),rule)
            require(numbers(four,'n e') == (13,from4-(sw if removed else 0)),rule)
            require(summary('entry',ch,rule,'0')['h250'] == 0,rule)
    require([d['by'][f'r06/none/{r}/1']['te'] for r in RULES] == [44,38,37,37,37,44],'R06 q1')
    require([d['origin'][f'r06/none/{r}/4']['e'] for r in RULES] == [9,3,3,3,3,9],'R06 from q4')


def main():
    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    d = source('471',REV,'return',('capture470.py','edges471.py','edges471.json',
                                   '@phase_handoff469.py','@phase_pending467b.py','@phase_scope467.py'))
    old = reference('470','fd96ffc0ec1911a45f36e1e23bf2eb61561b078d271812b6d869b30aa06de866')
    e = json.loads((HERE/'edges471.json').read_text(encoding='utf8'))
    require(digest(e) == 'aeb3bf1ee3735c86ced14c01845e022956a3783119ce55348aaab41d0285d0fe','edges 471')
    validate(d,e,old)
    edits = [('by','r06/none/base/1','te'), ('by','r04/fifth/pooled/1','removed'),
             ('entry','r04/full/union/0','h250'), ('origin','r06/none/switch/4','e'),
             ('by','r06/none/operation/1','th'), ('r05','target/1','first_record'),
             ('r06/held_out_test','visible/4>1','skipped'), ('all','totals','right_censored')]
    for section,key,field in edits:
        a,b = deepcopy(d),deepcopy(e)
        row = (a if section in a else b)[section][key]
        row[field] = row.get(field,0)+1
        try:
            validate(a,b,old)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',section,key,field))
    require(digest(d) == '0a740d6868ba8554c11e7f3fd11e071bc376df6aa93aa11f90ee2417b5dbbcd0','471 totals')
    print('471 verified. 3599 transitions, 3464 visible changes, 2660 windows with a request in 250 ms.')
    print('No codes: q1 errors 67 -> 57 of 1210, direct q4 to q1 13 -> 4 of 13.')
    print('Pooled and operation have equal aggregate counts. No per-request equivalence check.')
    print(len(edits),'altered tables rejected.')


if __name__ == '__main__':
    main()
