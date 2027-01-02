"""Keep the strict timing panel separate from the historical 485 and 486 panels."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
TEMPO = ('fast','slow')
ROWS = [('service','Чтение локальной оценки службой'),
        ('remote','Получение отдельным процессом'),
        ('back','Возврат подтверждён в регистре'),
        ('return_use','Возврат с сигналами между вызовами'),
        ('read_use','Чтение службой с сигналами между вызовами')]


def read():
    doc = json.loads((HERE/'results487a.json').read_bytes())
    if doc['seal'] != json.loads((HERE/'seal487a.json').read_bytes()):
        raise ValueError('seal')
    return doc


def group(doc, rule, tag='all', modes=TEMPO, scope='first'):
    return sum((Counter(doc['groups'].get('/'.join((s,scope,rule,tag)),{}))
                for s in modes),Counter())


def ok(r):
    return int(r['n']>0 and 5*r['strict']>=4*r['n'] and 20*r['e']<=r['n'])


def limits(doc):
    # Hold delivery, message availability and control pairing fixed. Only
    # substitute the correct singleton for the answer at its observed time.
    rows = []
    for k,title in ROWS[-2:]:
        ns = hits = ceiling = need = deficit = fixed = 0
        for mode in TEMPO:
            for q in range(6):
                r = group(doc,k,'q'+str(q),[mode])
                n,h,p = r['n'],r['strict'],r['possible']
                if not n or not (h<=p<=min(r['common'],h+r['set']+r['e'])<=n):
                    raise ValueError((mode,q,k))
                required = (4*n+4)//5
                ns += n
                hits += h
                ceiling += p
                need += required
                deficit += max(0,required-h)
                fixed += max(0,required-p)
        if ns!=group(doc,k)['n'] or not 0<=deficit-fixed<=ceiling-hits:
            raise ValueError(k)
        rows.append((title,ns,hits,ceiling,need,deficit,fixed))
    return rows


def panel(doc):
    lines = ['<!-- lab02:487:start -->',
             '| Новые пары 487А, первый ответ после перехода | Верно без срока | В местный срок | Строго с контролем | Исключений | Фаз с 80/5 при 80 мс | При 320 мс |',
             '|---|---:|---:|---:|---:|---:|---:|']
    for k,title in ROWS:
        r = group(doc,k)
        phases = [sum(ok(group(doc,k,'q'+str(i),[s])) for i in range(6))
                  for s in TEMPO]
        cells = [f"{r[col]}/{r['n']}" for col in ('h','own','strict')]
        cells += [str(r['e'])] + [str(v)+'/6' for v in phases]
        lines.append('| '+' | '.join([title]+cells)+' |')
    lines += ['', '| При тех же временах и сопоставлениях | Сейчас | Предел при безошибочном ответе | Сумма минимумов по фазам и темпам | Не хватает по условиям | Из них одной заменой ответа не исправить |',
              '|---|---:|---:|---:|---:|---:|']
    for title,n,h,p,minimum,short,remain in limits(doc):
        lines.append(f'| {title} | {h}/{n} | {p}/{n} | {minimum} | {short} | {remain} |')
    return '\n'.join(lines+['<!-- lab02:487:end -->'])


def details(doc):
    for k,_ in ROWS:
        r = group(doc,k)
        components = 'no_message wrong set no_request late prefix both origin relative strict'.split()
        if sum(r[c] for c in components) != r['n']:
            raise ValueError(k)
        print(k,{c:r[c] for c in components})
    for new,base in [('back','service'),('return_use','back'),('read_use','read_back'),
                     ('use','body'),('use','remote')]:
        per=[]
        for b in doc['blocks']:
            r = Counter(b['counts'].get('first/'+new+'/all',{}))
            prev = Counter(b['counts'].get('first/'+base+'/all',{}))
            delta=r['strict']-prev['strict']
            if delta != r[base+'_strict_gain']-r[base+'_strict_loss']:
                raise ValueError((b['mode'],b['level'],new,base))
            if r['n']:
                per.append(delta)
        print(new,base,'change by pair',per,'without one pair',
              min(sum(per)-d for d in per),max(sum(per)-d for d in per))


if __name__ == '__main__':
    data=read()
    view=panel(data)
    if sys.argv[1:]==['--print']:
        print(view)
    elif sys.argv[1:]==['--details']:
        details(data)
    else:
        status=(HERE.parents[1]/'LAB02_STATUS.md').read_text('utf8')
        if len(sys.argv)!=1 or status.count(view)!=1 or status.count('<!-- lab02:487:')!=2:
            raise ValueError('status')
        print('487 decision clocks agree with the status card')
