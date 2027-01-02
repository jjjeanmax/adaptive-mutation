"""Generate and check the new status panel without modifying the 485 baseline."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
TEMPO = ('fast', 'slow')
PHASES = tuple('q'+str(i) for i in range(6))
ARMS = ('primary_joint', 'split_joint', 'union', 'split_simple')


def need(value, tag):
    if not value:
        raise ValueError(tag)


def get(name):
    def load(prefix):
        return json.loads((HERE/(prefix+'486'+name+'.json')).read_bytes())
    doc = load('results')
    need(doc['seal'] == load('seal'), name)
    return doc


def total(rows):
    return sum(map(Counter, rows), Counter())


def show(n):
    return format(n, ',').replace(',', ' ')


def passed(r):
    return r['n'] > 0 and 5*r['strict'] >= 4*r['n'] and 20*r['e'] <= r['n']


def check_live(doc):
    groups = doc['groups']
    blocks = doc['blocks']
    need(sorted((b['mode'], b['level']) for b in blocks) ==
         [(s, i) for s in TEMPO for i in range(6)], 'pairs')
    for s in TEMPO:
        for scope in ('first','op'):
            for arm in doc['seal']['arms']:
                prefix = s+'/'+scope+'/'+arm+'/'
                whole = Counter(groups[prefix+'all'])
                role = ('active','stopped') if scope=='first' else (
                    'incident','preparation','routine')
                for partition in (PHASES, role, ('visible','hidden','absent')):
                    need(total(groups.get(prefix+key,{}) for key in partition) == whole,
                         (prefix, partition))
                key = scope+'/'+arm+'/all'
                pairs = [b for b in blocks if b['mode']==s]
                for b in pairs:
                    need((key not in b['counts']) == (scope=='first' and b['level']==0),
                         (s, key, b['level']))
                need(whole == total(b['counts'].get(key,{}) for b in pairs), key)
                for tag in (*PHASES,'all'):
                    r = Counter(groups.get(prefix+tag,{}))
                    need(0 <= r['strict'] <= r['own'] <= r['h'] <= r['arrived'] <= r['n']
                         and r['strict'] <= r['possible'] <= r['common'] <= r['n']
                         and r['h']+r['e']+r['missing'] <= r['n'], (prefix,tag))
                    for ref, rule in [('base','primary_joint'),('direct','split_simple')]:
                        k = '/'.join((s,scope,rule,tag))
                        base = Counter(groups.get(k,{}))
                        need(r['n']==base['n'], k)
                        for field in ('strict','h','e'):
                            p = ref+'_'+field
                            need(r[field]-base[field]==r[p+'_gain']-r[p+'_loss'], (k,p))
        for arm in ARMS:
            need(Counter(groups.get(s+'/first/'+arm+'/q0',{})) ==
                 Counter(groups.get(s+'/first/'+arm+'/stopped',{})), (s,arm))


def sensitivity(c):
    # The 12 units are paired executions, never individual independent calls.
    for scope in ('first','op'):
        rows = [Counter(b['counts'].get(scope+'/split_joint/all',{})) for b in c['blocks']]
        t = total(rows)
        rates = [(t['strict']-r['strict'])/(t['n']-r['n']) for r in rows]
        print(scope, 'strict range leaving out one pair', min(rates), max(rates))
        print(scope, 'strict gains by pair', [r['base_strict_gain'] for r in rows])
    for s in TEMPO:
        def gap(q):
            a = Counter(c['groups'].get(s+'/first/split_joint/'+q,{}))
            return max(0, (4*a['n']+4)//5 - a['possible'])
        print(s, 'minimum additional timely positions by phase', [gap(q) for q in PHASES])


def build():
    a, e, c = map(get, 'aec')
    check_live(c)
    lines = ['<!-- lab02:486:start -->',
             '| Потеря 4/32, без срока | Верно | Исключений | Истина среди нескольких фаз | Нет ответа | Прошли | Прошли из записей со всеми фазами |',
             '|---|---:|---:|---:|---:|---:|---:|']
    for group, sources in [('R04 и R05', ('r04','r05')), ('R06', ('r06',))]:
        for doc, rule, desc in [(a,'primary/joint','один источник'),
                                (e,'split/union','с резервом'),
                                (e,'shared_split/union','потеря 1/4 резерва')]:
            t = total(doc['totals'][s+'/'+rule+'/all'] for s in sources)
            b = total(doc['blocks'][s+'/'+rule] for s in sources)
            h, n, err, gap = map(t.__getitem__, ('h','n','e','missing'))
            lines.append(f"| {group}, {desc} | {show(h)}/{show(n)} | {err} | "
                         f"{show(n-h-err-gap)} | {show(gap)} | {b['passed']}/{b['n']} | "
                         f"{b['pass_six']}/{b['six']} |")
    lines += ['','| Новые пары 486В, переходы | Верно вовремя | Исключений | Фаз с 80/5 при 80 мс | При 320 мс |',
              '|---|---:|---:|---:|---:|']
    for rule, name in zip(ARMS, ('Основной канал','С резервом','С резервом и объединением',
                                'Прямое правило с резервом'), strict=True):
        def row(s, q):
            return Counter(c['groups'].get('/'.join((s,'first',rule,q)),{}))
        phases = [sum(passed(row(s,q)) for q in PHASES) for s in TEMPO]
        t = total(row(s,'all') for s in TEMPO)
        lines.append(f"| {name} | {t['strict']}/{t['n']} | {t['e']} | "
                     f"{phases[0]}/6 | {phases[1]}/6 |")
    lines.append('<!-- lab02:486:end -->')
    return '\n'.join(lines)


if __name__ == '__main__':
    view = build()
    if sys.argv[1:] == ['--print']:
        print(view)
    elif sys.argv[1:] == ['--sensitivity']:
        sensitivity(get('c'))
    else:
        status = (HERE.parents[1]/'LAB02_STATUS.md').read_text('utf8')
        need(len(sys.argv)==1 and status.count(view)==1 and
             status.count('<!-- lab02:486:')==2, 'status')
        print('486 delivery, live transitions and status card agree')
