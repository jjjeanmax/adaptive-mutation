"""Aggregate consistency only. Local, no SQL execution or external data."""
from pathlib import Path
import json

HERE = Path(__file__).absolute().parent


def read(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


def check(name, seal, n, keys):
    rows = read(name)
    stamp = (HERE/('SEAL'+seal+'.md')).read_text('utf8')
    assert all(str(x) in stamp for x in (rows['seed'],rows['sha256'],n))
    for k,row in rows['total'].items():
        if k.startswith('cancel/'):
            assert row['n']==768 and row['singleton']+row['retired']==768
            continue
        assert row['n']==row['correct']+row['excluded']+row['ambiguous']
        assert 0<=row[keys[0]]<=row[keys[1]]<=row['correct']
        for field in ('phase','by_position','by_size','order'):
            if field not in rows:
                continue
            group = [v for i,v in rows[field].items() if i.startswith(k+'/')]
            assert group and all(sum(v[f] for v in group)==row[f] for f in row)
    return rows


def main():
    assert __debug__
    a = check('bound358','358',3840,('before_read','before_step'))
    b = check('queue358','358R',2304,('read','step'))
    assert sum(v['n'] for k,v in a['total'].items() if k.endswith('/combined'))==3840
    assert sum(v['n'] for k,v in b['total'].items() if k.startswith('early/'))==2304
    for k,row in a['pairs'].items():
        assert row['n']*2==a['total'][k]['n']
        for f,j in (('both','correct'),('read','before_read'),('step','before_step')):
            assert 0<=a['total'][k][j]-row[f]*2<=row['n']-row[f]
    for k in ('carry','combined'):
        assert all(sum(v[f] for i,v in a['change'].items() if i.startswith(k+'/'))==total
                   for f,total in a['total']['clean/'+k].items())
    assert a['audit']['selected']==a['audit']['inserted']==1152 and a['audit']['no_effect']==768
    assert a['pairs']['clean/combined']==dict(both=384,n=384,read=0,step=352)
    assert a['total']['clean/combined']['before_read']==36
    assert a['total']['clean/combined']['before_step']==734
    for mode in ('missing','stale'):
        assert a['total'][mode+'/combined']['ambiguous']==768
    assert a['total']['cancel/combined']['retired']==768
    assert b['by_position']['early/stable/later']['posted']==324
    assert b['by_position']['early/stable/later']['read']==71
    for k in ('early','pickup'):
        assert b['total'][k+'/wrong']['excluded']==576
        assert b['total'][k+'/late']['zero_control']==1
    borg = read('borg358')
    u = borg['usage1']['interval_counts']
    assert u['time_candidates_2']==u['both_intervals_but_only_older_host']+u['with_host_candidates_2']==15
    for k in ('part1','part2','part2_jobs_absent_from_part1'):
        for method in borg[k]['simulated_delivery'].values():
            assert all(sum(v.values())==borg[k]['eligible'] for v in method.values())
    print('OK 3840 paired and 2304 triple conditions, Borg counts')


if __name__=='__main__':
    main()
