"""Verify the sealed forecast digest, paired counts, timing and public case."""
from collections import Counter
from datetime import datetime, timezone, timedelta
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from calibration369 import digest, require


def read(name):
    return json.loads((HERE / name).read_bytes())


def sec_case():
    # Two public links retained in the 9 January conversation, not raw events.
    ids = [1744829327294837236, 1744837121406349714]
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    times = [epoch + timedelta(milliseconds=(p >> 22) + 1288834974657) for p in ids]
    local = timezone(timedelta(hours=-5))
    require([t.astimezone(local).strftime('%Y-%m-%d %H:%M') for t in times] ==
            ['2024-01-09 16:11', '2024-01-09 16:42'])
    require(times[1]-times[0] == timedelta(milliseconds=1858261))
    # Labels manually transcribed from the SEC statement. Counts only.
    groups = {'post': [1, 1, 0], 'delete': [1, 0]}
    n = sum(map(len, groups.values()))
    best = sum(max(Counter(scores).values()) for scores in groups.values())
    require((n, best) == (5, 3))
    require(all(set(scores)=={0, 1} for scores in groups.values()) and n < 20)
    print([t.isoformat() for t in times], best, n)


def aggregate():
    seal = read('seal402.json')
    r = read('results402.json')
    b = read('results402b.json')
    require(seal['summary'] == r['seal'])
    require(digest([r['seal']]) == seal['observations'])
    require(b['source'] == r['seal']['forecasts'])
    require(sum(v['bound']+v['unbound'] for k, v in r['counts'].items()
                if k!='r06_24') == r['seal']['checks']['operations'])
    for name, archive in r['archives'].items():
        for key, items in archive.items():
            items['protect'] = b['archives'][name][key]
        for tag, items in archive.items():
            for arm, v in items.items():
                ref = items['prev']
                n = v['n']
                require(ref['n']==n and 0<=v.get('correct',0)<=n-v.get('excluded',0)<=n)
                if tag.startswith('actual'):
                    require(v.get('clean',0)<=v.get('before',0)<=v.get('linked',0)
                            <=v.get('known',0)<=v.get('window',0)<=v.get('observed',0)<=n)
                    require(v.get('unique',0)<=v.get('anonymous',0)
                            <=v.get('conditional',0)<=v.get('correct',0))
                    require(v.get('linked',0)<=v.get('conditional',0)<=v.get('window',0))
                else:
                    require(v['correct']-ref['correct']==v['gain']-v['loss'])
                    require(v['excluded']-ref['excluded']==v['added']-v['removed'])
                    require(v['anonymous']<=v['correct'] and v['anonymous_ex']<=v['excluded'])
                    if arm == 'protect':
                        require(not v['loss'] and not v['removed'])
                        if tag in ('routine','to_q0','q0','prep'):
                            require(not v['added'])
        for target, parts in [('all', ['q'+str(i) for i in range(6)]),
                              ('actual', ['actual_q'+str(i) for i in range(6)]),
                              ('transition', ['to_q'+str(i) for i in range(6)]),
                              ('q0', ['prep','routine'])]:
            for arm, v in archive[target].items():
                total = Counter()
                for key in parts:
                    if key in archive:
                        total.update(archive[key][arm])
                require(total==Counter(v))
        require(r['counts'][name]['bound']==archive['all']['prev']['n'])
        for arm in ('prev','narrow','protect'):
            a = archive['actual'][arm]
            print(name, arm, [(archive[k][arm]['correct'],archive[k][arm]['excluded'])
                              for k in ('all','routine','transition')],
                  a['conditional'],a['before'],a['clean'],a['anonymous'])
    main = r['archives']['r06']
    require(main['actual_q0']['prev']['n']==678 and main['actual_q0']['prev']['window']==0)
    require(main['transition']['narrow']['correct']==2480)
    require(main['routine']['narrow']['added']==2)
    require(b['examples']['GGC'][-1]==[2,2,2])


if __name__ == '__main__':
    sec_case()
    aggregate()
