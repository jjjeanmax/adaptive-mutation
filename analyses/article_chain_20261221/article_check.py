"""Offline editorial checks for an explicitly selected set of project DOCX files."""
import argparse
from dataclasses import dataclass
from datetime import datetime
import hashlib
from io import BytesIO
from itertools import combinations
from pathlib import Path
import re
import unicodedata
import xml.etree.ElementTree as ET
import zipfile

W = '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'
WINDOW = 15
BIB = {'библиографический список', 'литература', 'список литературы'}
ENTRY = re.compile(r'^(?:\[(\d+)\]|(\d+)\.)\s+')
GROUP = re.compile(r'\[([1-9]\d*(?:\s*[-–—]\s*[1-9]\d*)?(?:\s*,\s*[1-9]\d*(?:\s*[-–—]\s*[1-9]\d*)?)*)\]')
AI = re.compile(r'\b(?:chatgpt|claude|codex|gpt-\d|деклараци\w* об использовании|'
                r'(?:использован\w*|применени\w*) (?:генеративного )?(?:ии\b|искусственного интеллекта))', re.I)


def citations(lines):
    found = set()
    for line in lines:
        for group in GROUP.findall(line):
            for part in group.split(','):
                ends = list(map(int, re.split('[-–—]', part)))
                if not 1 <= ends[0] <= ends[-1] <= 9999:
                    raise ValueError('Проверить диапазон ссылок вручную')
                found.update(range(ends[0], ends[-1]+1))
    return found


@dataclass
class Check:
    number: int
    name: str
    digest: str
    grams: set
    count: int
    cited: set
    entries: list
    marker: bool


def paragraph_text(paragraph):
    """Keep Word's explicit whitespace without splitting a word across runs."""
    parts = []
    for token in paragraph.iter():
        if token.tag == W+'t':
            parts.append(token.text or '')
        elif token.tag in (W+'br', W+'tab', W+'cr', W+'ptab'):
            parts.append(' ')
        elif token.tag == W+'noBreakHyphen':
            parts.append('-')
    return ''.join(parts)


def inspect(number, name, data):
    with zipfile.ZipFile(BytesIO(data)) as doc:
        root = ET.fromstring(doc.read('word/document.xml'))
    paras = [paragraph_text(p).strip() for p in root.iter(W+'p')]
    headings = [p.casefold().rstrip('.') for p in paras]
    start = headings.index('введение') + 1
    end = next((i for i in range(start,len(paras)) if headings[i] in BIB),None)
    if end is None:
        raise ValueError(f'Нет границы списка литературы в {name}')
    body = paras[start:end]
    entries = []
    for line in paras[end+1:]:
        if line.casefold().startswith(('references', 'приложение')):
            break
        m = ENTRY.match(line)
        if m:
            entries.append(int(m[1] or m[2]))
    words = re.findall(r'[^\W\d_]+', unicodedata.normalize('NFC', ' '.join(body)).casefold())
    if len(words)<WINDOW or not entries:
        raise ValueError(f'Не удалось проверить основной текст или нумерацию в {name}')
    grams = {tuple(words[i:i+WINDOW]) for i in range(len(words)-WINDOW+1)}
    return Check(number, name, hashlib.sha256(data).hexdigest(), grams, len(words),
                 citations(body), entries, any(AI.search(s) for s in paras))


def pairs(checks):
    return [(i,j,len(a.grams & b.grams)) for (i,a),(j,b) in combinations(enumerate(checks,1),2)
            if a.number != b.number]


def numbers(items):
    return ', '.join(map(str,sorted(items))) or '—'


def report(checks):
    compared = pairs(checks)
    hits = sum(n>0 for _,_,n in compared)
    lines = [
        '# Предварительная проверка рукописей',
        '',datetime.now().astimezone().isoformat(timespec='seconds'),'',
        f'Проверено файлов {len(checks)}, статей {len(set(c.number for c in checks))}. '
        f'Совпадения обнаружены в {hits} из {len(compared)} пар файлов разных статей.',
        '', 'Для каждой версии требуется официальный отчёт и экспертный разбор. '
        'Оригинальность по базам ЮФУ и результат проверки на ИИ этим способом установить нельзя.',
        '', '## Версии и ссылки','',
        '| № файла | Статья | DOCX | Записей | Нет в списке | Нет ссылки в основном тексте | Нумерация подряд | Есть ключевые слова об ИИ |',
        '|---|---|---|---|---|---|---|---|']
    for i,c in enumerate(checks,1):
        ids = set(c.entries)
        order = 'да' if c.entries==list(range(1,len(c.entries)+1)) else 'проверить'
        lines.append(f'| {i} | {c.number} | {c.name} | {len(c.entries)} | {numbers(c.cited-ids)} | '
                     f'{numbers(ids-c.cited)} | {order} | {"да" if c.marker else "нет"} |')
    lines += [
        '', '## Как читать результаты','',
        f'Сопоставлены цепочки из {WINDOW} следующих подряд слов. Это выбранная длина для внутренней проверки. '
        'Слова выделены по буквам без учёта регистра, цифр и пунктуации. Учитывается основной текст от введения '
        'до списка литературы вместе с таблицами. Разные варианты одной работы исключены из пар. '
        'Аннотации, приложения после библиографии, сноски, формулы Word и текст на изображениях требуют отдельной проверки.',
        '', 'Ссылки проверены по номерам в квадратных скобках, включая группы через запятую и диапазоны. '
        'Соответствие мысли первоисточнику, заимствование идей и переводов, DOI и самоцитирование проверяет автор. '
        'Ключевые слова о применении ИИ и названия отдельных инструментов ищутся в тексте DOCX. '
        'Наличие и отсутствие этих слов ничего не доказывают об авторстве или соблюдении правил.',
        '', '## Пары разных статей','',
        '| Файл | Файл | Общих уникальных цепочек |','|---|---|---|']
    lines += [f'| {i} | {j} | {n} |' for i,j,n in compared]
    lines += ['', '## Контроль точной версии', '',
              'Новое сохранение с изменением файла требует новой сверки. '
              'Отчёт другой версии автоматически не переносится. Для каждой версии заполните отдельную запись после проверки.']
    for i,c in enumerate(checks,1):
        lines += ['',f'### Файл {i} · {c.name}', '', f'SHA-256 {c.digest}', '',
                  '- [ ] Подтверждены источники цитат, формул, иллюстраций, прежних публикаций авторов и результатов.',
                  '- [ ] Установлены правила издания. Сверены журнал использования ИИ и фактический вклад автора.',
                  '- [ ] Официальный отчёт о совпадениях, дата, номер, профиль проверки и результат ____________________',
                  '- [ ] Модуль проверки ИИ, доступность, результат и разбор выделенных фрагментов ____________________',
                  '- [ ] Решение эксперта, замечания, исправления и повторная проверка ____________________']
    return '\n'.join(lines)+'\n'


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--root',type=Path,required=True)
    cli.add_argument('--output',type=Path,required=True)
    cli.add_argument('files',nargs='+',metavar='N=relative.docx')
    args = cli.parse_args()
    checks,seen = [],set()
    root = args.root.resolve(strict=True)
    for spec in args.files:
        num,_,name = spec.partition('=')
        path = (root/name).resolve(strict=True)
        if (not re.fullmatch('[1-9][0-9]*',num) or path in seen or path.suffix.lower()!='.docx'
                or not path.is_relative_to(root)):
            cli.error('Нужны разные DOCX в указанной папке и номера статей')
        seen.add(path)
        checks.append(inspect(int(num),path.name,path.read_bytes()))
    dest = args.output.resolve()
    if dest.suffix.lower()!='.md' or not dest.is_relative_to(root) or any(
            (p/'.git').exists() for p in dest.parents):
        cli.error('Сохраняйте локальный протокол в папке рукописей вне репозитория')
    text = report(checks)
    with dest.open('x',encoding='utf-8') as out:
        out.write(text)
    print(text.splitlines()[4])


if __name__=='__main__':
    main()
