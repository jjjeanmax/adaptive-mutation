"""Cross-check the status and the matched-role bound without reading the traces."""
from collections import Counter
from itertools import product
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE/name).read_bytes())


def check(ok):
    if not ok:
        raise ValueError('check summary, design and status')


def bound():
    """Enumerate design points, not draws of the execution clock.

    A rule sees the prefix, timing condition and public registration. Grant it
    the current program and offset as well, even after an invisible change.
    With these ideal extra variables and a stable rule, both roles still have
    equal multiplicity at *each* point. No role, order or observation ID.
    """
    hist = [Counter(), Counter()]
    cost = [Counter(), Counter()]
    for (a,b),prefix,channel,pace,distance,previous in product(
            product((0,1), repeat=2), range(3), range(4), range(2), range(8), range(2)):
        for side, program in enumerate((a,b)):
            key = prefix,channel,pace,distance,previous,program
            hist[side][key] += 1
            if program and distance:
                cost[side][key] += 1
    check(hist[0]==hist[1] and cost[0]==cost[1])
    n = hist[0].total()
    return n,n//20,(4*n+4)//5,cost[0].total()


def panel():
    a,c = read('results488a.json'),read('results488c.json')
    for s,doc in [('a',a),('c',c)]:
        check(doc['seal']==read('seal488'+s+'.json'))
    n,limit,minimum,affected = bound()
    g = a['groups']
    check(n==g['all/open/q0']['n']==g['all/open/q3']['n'])
    check(affected==n-g['all/always/q0']['delivered']==n-g['all/always/q3']['delivered'])
    lines = ['<!-- lab02:488:start -->',
        '| 488А, по одной попытке на задание | Штатных записей из '+str(n)+' | Потеряно штатных | Не получен второй результат | Полезных пар | Из них с ограничением до вызова |',
        '|---|---:|---:|---:|---:|---:|']
    for k,title in [('open','Без ограничения'),('always','Всегда только совпадение'),
            ('alarm','По открытию сеанса'),('late','Расчёт при запросе'),
            ('direct','Прямое правило заранее'),('phase','По оценке фазы заранее')]:
        u,v,w = (g['all/'+k+'/'+h] for h in ('q0','q3','pair'))
        check(w['n']==u['n']==v['n']==n and w['useful_before']<=w['useful']<=n-v['delivered'])
        lines.append(f"| {title} | {u['delivered']} | {n-u['delivered']} | {n-v['delivered']} | {w['useful']} | {w['useful_before']} |")
    lines.extend(['',f'Для постоянного правила на признаках плана 488А при лимите исключений 5 % потолок по каждой роли составляет {limit}/{n}, требуется {minimum}/{n}. Это граница на данном составе пар без использования часов исполнения.',''])
    modes = c['seal']['modes'][:6]
    for k,label in [('tasks','Только задачи'),('scope','Задачи и таймеры')]:
        rows = [m+'/'+t+'/'+k for m,t in product(modes,('near','later'))]
        total = sum((Counter(c['plain']['retire'][key]) for key in rows),Counter())
        immediate,later = [sum(c['triple'][key]['strict'] for key in rows[j::2]) for j in (0,1)]
        m=total['n']//2
        lines.append(f"* 488В. {label}. Отзыв за 250 мс в {total['ok']}/{2*m} случаях, до немедленного чтения с двумя контролями {immediate}/{m}, при паузе 15 мс {later}/{m}.")
    lines.append('<!-- lab02:488:end -->')
    return '\n'.join(lines)


if __name__=='__main__':
    view=panel()
    if sys.argv[1:]==['--print']:
        print(view)
    else:
        status=(HERE.parents[1]/'LAB02_STATUS.md').read_text('utf8')
        check(len(sys.argv)==1 and status.count(view)==1 and status.count('<!-- lab02:488:')==2)
        print('488A and 488C match the card. Role totals, error bound, minimum, susceptible rows:',bound())
