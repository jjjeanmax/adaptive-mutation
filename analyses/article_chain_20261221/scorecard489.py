"""One comparable panel. No data downloads or predictor imports."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent


def read(key):
    d,s = [json.loads((HERE/(prefix+key+'.json')).read_bytes())
           for prefix in ('results','seal')]
    if d['seal'] != s:
        raise ValueError(key)
    return d


def total(table, paths):
    return sum((Counter(table[k]) for k in paths),Counter())


def panel():
    a,b,c,d = (read('489'+k) for k in 'abcd')
    if not a['seal']['training'] == c['seal']['training'] == d['seal']['training']:
        raise ValueError('different models')
    rows = ['<!-- lab02:489:start -->',
            '| Одинаковые записи, без срока | Верно | Исключена истина | Несколько фаз с истиной | Пропуски | При смене фазы | Прошли | Из них со всеми шестью |',
            '|---|---:|---:|---:|---:|---:|---:|---:|']
    for srcs,name in [(('r04','r05'),'R04 и R05'),(('r06',),'R06')]:
        for plan,label in [('full','полные'),('4/32','потеря 4/32')]:
            for method,title in [('base','485В'),('mixed','489А mixed'),('profile','489А profile'),('bounded','489Г')]:
                data = d["whole"] if method == "bounded" else a
                paths = [src+'/'+plan+'/'+method for src in srcs]
                t = total(data['totals'],[x+'/all' for x in paths])
                h = total(data['totals'],[x+'/transition' for x in paths])
                g = total(data['blocks'],paths)
                u = t['n'] - t['h'] - t['e'] - t['missing']
                rows.append(f"| {name}, {label}, {title} | {t['h']}/{t['n']} | {t['e']} | {u} | {t['missing']} | "
                            f"{h['h']}/{h['n']} | {g['passed']}/{g['n']} | {g['pass_six']}/{g['six']} |")
    counts = []
    for arm in ('background','inline'):
        r = total(b['retire'],[m+'/near/'+arm for m in read('488c')['seal']['modes'][:6]])
        counts.append(f"{r['strict']}/{r['n']}")
    rows.extend(['',f"**489Б.** Снятие прежней оценки до контрольного действия без паузы при двух контролях. "
                 f"Фоновый поток {counts[0]}, планировщик {counts[1]}."])
    for srcs,name in [(('r04','r05'),'R04 и R05'),(('r06',),'R06')]:
        newer = total(d['prefix']['totals'],[src+'/full/bounded/first8/paired' for src in srcs])
        old = total(c['totals'],[src+'/full/mixed/first8/paired' for src in srcs])
        rows.extend(['',f"**489В, {name}.** Первые восемь обращений в парных записях при полном журнале. "
                     f"При сбросе истории верны {old['reset_h']}/{old['n']}, исключений {old['reset_e']}. "
                     f"С историей другой задачи верны {old['joined_h']}/{old['n']}, исключений {old['joined_e']}. "
                     f"При ограничении веса чужой истории в 489Г верны {newer['joined_h']}/{newer['n']}, исключений {newer['joined_e']}."])
    return '\n'.join([*rows,'<!-- lab02:489:end -->'])


if __name__ == '__main__':
    text = panel()
    if sys.argv[1:] == ['--print']:
        print(text)
    else:
        status = (HERE.parents[1]/'LAB02_STATUS.md').read_text('utf8')
        if len(sys.argv)!=1 or status.count(text)!=1 or status.count('<!-- lab02:489:')!=2:
            raise ValueError('status card mismatch')
        print('489 A, B, C and D match the status card.')
